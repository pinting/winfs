// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"winvol.test/internal/hostexec"
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
)

// LUKS images for luks_user_test, made with the real cryptsetup (luksFormat, luksAddKey and
// luksDump work on plain files, no device mapper needed), plus edge cases made by editing
// cryptsetup's headers. Each "ok" image also gets a known plaintext, encrypted into the
// start of its payload with Go's AES, so the test checks the whole path from passphrase to
// plaintext.
//
// A manifest line is key=value pairs separated by spaces (binary values in hex).

var (
	fastArgon  = []string{"--pbkdf-memory", "32768", "--pbkdf-force-iterations", "4", "--pbkdf-parallel", "2"}
	fastPBKDF2 = []string{"--pbkdf-force-iterations", "1000"}
	pbkdf2     = append([]string{"--pbkdf", "pbkdf2"}, fastPBKDF2...)
	argon2id   = append([]string{"--pbkdf", "argon2id"}, fastArgon...)
	pass       = []byte("correct horse battery staple")
)

const ptLen = 256 * 1024

// kv is one manifest line, in order.
type kv []string

func (l kv) with(k string, v any) kv { return append(l, k+"="+fmt.Sprint(v)) }

// info is what an "ok" image's manifest lines say about its payload.
type info struct {
	version, sector int
	cipher          string
	offset, ivTweak int64
	ptSHA           string
}

func (i info) kv(withPayload bool) kv {
	l := kv{}.with("version", i.version)
	if withPayload {
		l = l.with("cipher", i.cipher).with("sector", i.sector).with("offset", i.offset).with("ivtweak", i.ivTweak).
			with("ptsha", i.ptSHA).with("ptlen", ptLen)
	}
	return l
}

type gen struct {
	dir      string
	manifest []string
}

func (g *gen) path(name string) string { return filepath.Join(g.dir, name) }

func (g *gen) add(name, expect string, pw []byte, extra kv) {
	l := kv{"file=" + g.path(name), "expect=" + expect, "pass=" + hex.EncodeToString(pw)}
	g.manifest = append(g.manifest, strings.Join(append(l, extra...), " "))
}

func run(stdin []byte, argv ...string) (string, error) {
	r, err := hostexec.Must(stdin, argv...)
	return string(r.Stdout), err
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func (g *gen) format(name string, pw []byte, args ...string) string {
	p := g.path(name)
	_ = os.Remove(p)
	check(image.Sparse(p, 40<<20))
	_, err := run(pw, append(append([]string{"cryptsetup", "luksFormat", "--batch-mode", "--key-file", "-"}, args...), p)...)
	check(err)
	return p
}

// addKey adds newPW (cryptsetup reads the existing passphrase from --key-file, the new one
// from the positional file).
func addKey(p string, oldPW, newPW []byte, args ...string) {
	nf := p + ".newkey"
	check(os.WriteFile(nf, newPW, 0o600))
	defer os.Remove(nf)
	_, err := run(oldPW, append(append([]string{"cryptsetup", "luksAddKey", "--batch-mode", "--key-file", "-"}, args...), p, nf)...)
	check(err)
}

func volumeKey(p string, pw []byte) []byte {
	k, err := luks.VolumeKeyOf(p, pw, "")
	check(err)
	return k
}

func dumpJSON(p string) map[string]any {
	out, err := run(nil, "cryptsetup", "luksDump", "--dump-json-metadata", p)
	check(err)
	var md map[string]any
	check(json.Unmarshal([]byte(out), &md))
	return md
}

func num(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case string:
		var n int64
		fmt.Sscan(x, &n)
		return n
	}
	panic(fmt.Sprintf("not a number: %v", v))
}

// payloadInfo reads the cipher and payload layout from the image's header.
func payloadInfo(p string) info {
	h, err := image.ReadAt(p, 0, 592)
	check(err)
	if bytes.Equal(h[:8], []byte("LUKS\xba\xbe\x00\x02")) {
		seg := luks.Obj(dumpJSON(p), "segments", "0")
		return info{version: 2, cipher: seg["encryption"].(string), sector: int(num(seg["sector_size"])),
			offset: num(seg["offset"]), ivTweak: num(seg["iv_tweak"])}
	}
	cstr := func(b []byte) string { return string(bytes.TrimRight(b, "\x00")) }
	return info{version: 1, cipher: cstr(h[8:40]) + "-" + cstr(h[40:72]), sector: 512,
		offset: int64(binary.BigEndian.Uint32(h[104:108])) * 512}
}

// writePayload encrypts a plaintext derived from seed into the payload and returns its SHA-256.
func writePayload(p string, in info, key []byte, seed string) string {
	pt := make([]byte, ptLen)
	sh := sha3.NewSHAKE256()
	sh.Write([]byte(seed))
	sh.Read(pt)
	cr, err := luks.NewSectorCipher(in.cipher, key, in.sector)
	check(err)
	ct, err := cr.CryptTweaked(0, uint64(in.ivTweak), pt, true)
	check(err)
	check(image.WriteAt(p, in.offset, ct))
	h := sha256.Sum256(pt)
	return hex.EncodeToString(h[:])
}

type okOpts struct {
	extraPW   [][]byte   // more passphrases
	extraArgs [][]string // their luksAddKey arguments
	extra     kv         // more manifest values
}

// ok makes an image that must open, with a payload to check.
func (g *gen) ok(name string, pw []byte, args []string, o okOpts) (string, []byte, info) {
	p := g.format(name, pw, args...)
	for i, e := range o.extraPW {
		addKey(p, pw, e, o.extraArgs[i]...)
	}
	key := volumeKey(p, pw)
	in := payloadInfo(p)
	in.ptSHA = writePayload(p, in, key, name)
	g.add(name, "ok", pw, append(append(kv{"key=" + hex.EncodeToString(key)}, in.kv(true)...), o.extra...))
	return p, key, in
}

// synth makes a LUKS2 image and then edits its metadata.
func (g *gen) synth(name, expect string, r luks.Rewriting, extra kv) {
	p := g.format(name, pass, pbkdf2...)
	key := volumeKey(p, pass)
	check(luks.Rewrite(p, r))
	if expect == "ok" {
		extra = append(kv{"key=" + hex.EncodeToString(key)}, extra...)
	}
	g.add(name, expect, pass, extra)
}

func set(path []string, k string, v any) func(md map[string]any) {
	return func(md map[string]any) { luks.Obj(md, path...)[k] = v }
}

func luksImages(dir string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	check(os.MkdirAll(dir, 0o755))
	g := &gen{dir: dir}
	args := func(a ...[]string) []string {
		var out []string
		for _, x := range a {
			out = append(out, x...)
		}
		return out
	}
	l2 := []string{"--type", "luks2"}
	l1 := []string{"--type", "luks1"}

	// LUKS2 with each KDF, cipher and sector size
	g.ok("l2_argon2id_xts512_4k.img", pass, args(l2, []string{"--cipher", "aes-xts-plain64", "--key-size", "512", "--sector-size", "4096"}, argon2id), okOpts{})
	g.ok("l2_argon2i_xts256_512.img", pass, args(l2, []string{"--cipher", "aes-xts-plain64", "--key-size", "256", "--sector-size", "512", "--pbkdf", "argon2i"}, fastArgon), okOpts{})
	g.ok("l2_pbkdf2_sha256_cbcessiv.img", pass, args(l2, []string{"--cipher", "aes-cbc-essiv:sha256", "--key-size", "256", "--sector-size", "512", "--hash", "sha256"}, pbkdf2), okOpts{})
	g.ok("l2_pbkdf2_sha512_cbcplain64_4k.img", pass, args(l2, []string{"--cipher", "aes-cbc-plain64", "--key-size", "128", "--sector-size", "4096", "--hash", "sha512"}, pbkdf2), okOpts{})
	g.ok("l2_pbkdf2_sha1_xts.img", pass, args(l2, []string{"--cipher", "aes-xts-plain64", "--key-size", "512", "--sector-size", "2048", "--hash", "sha1"}, pbkdf2), okOpts{})
	g.ok("l2_xts512_1k.img", pass, args(l2, []string{"--cipher", "aes-xts-plain64", "--key-size", "512", "--sector-size", "1024"}, argon2id), okOpts{})
	g.ok("l2_bigmeta.img", pass, args(l2, []string{"--luks2-metadata-size", "256k", "--luks2-keyslots-size", "4m", "--label", "BigMeta"}, argon2id),
		okOpts{extra: kv{"label=BigMeta"}})
	g.ok("l2_offset.img", pass, args(l2, []string{"--offset", "65536"}, pbkdf2), okOpts{})
	g.ok("l2_unicode_pass.img", []byte("pässwörd ✓"), args(l2, pbkdf2), okOpts{})
	g.ok("l2_empty_label_long_pass.img", bytes.Repeat([]byte("x"), 512), args(l2, pbkdf2), okOpts{})

	// several key slots: the other passphrases open too, wrong ones don't
	_, key, _ := g.ok("l2_multikey.img", pass, args(l2, argon2id), okOpts{extraPW: [][]byte{[]byte("second"), []byte("third")},
		extraArgs: [][]string{pbkdf2, fastArgon}})
	k := "key=" + hex.EncodeToString(key)
	g.add("l2_multikey.img", "ok", []byte("second"), kv{k, "slot_used=1", "version=2"})
	g.add("l2_multikey.img", "ok", []byte("third"), kv{k, "slot_used=2", "version=2"})
	g.add("l2_multikey.img", "ok", []byte("third"), kv{k, "slot=2", "slot_used=2", "version=2"})
	g.add("l2_multikey.img", "nokey", []byte("third"), kv{"slot=0"})
	g.add("l2_multikey.img", "nokey", []byte("wrong"), nil)
	g.add("l2_multikey.img", "nokey", append(append([]byte{}, pass...), '\n'), nil) // the newline is part of the passphrase
	g.add("l2_multikey.img", "nokey", []byte{}, nil)

	// priority 0 ("ignore") slots are skipped unless chosen; priority 2 slots go first
	p, key, in := g.ok("l2_priority.img", pass, args(l2, pbkdf2), okOpts{extraPW: [][]byte{[]byte("second")}, extraArgs: [][]string{pbkdf2}})
	check(luks.RewriteJSON(p, func(md map[string]any) {
		luks.Obj(md, "keyslots", "0")["priority"] = 0
		luks.Obj(md, "keyslots", "1")["priority"] = 2
	}))
	g.manifest = g.manifest[:len(g.manifest)-1]
	k = "key=" + hex.EncodeToString(key)
	g.add("l2_priority.img", "nokey", pass, nil)
	g.add("l2_priority.img", "ok", pass, append(kv{"slot=0", k, "slot_used=0"}, in.kv(true)...))
	g.add("l2_priority.img", "ok", []byte("second"), kv{k, "slot_used=1", "version=2"})

	// tokens of unknown types (systemd-tpm2) are ignored
	p, _, _ = g.ok("l2_token.img", pass, args(l2, pbkdf2), okOpts{})
	tok := g.path("token.json")
	check(os.WriteFile(tok, []byte(`{"type":"systemd-tpm2","keyslots":["0"],"tpm2-blob":"AAAA","tpm2-pcrs":[7],`+
		`"tpm2-policy-hash":"00","tpm2_pcrlock":false,"x":1.5e3}`), 0o644))
	_, err = run(nil, "cryptsetup", "token", "import", "--json-file", tok, p)
	check(err)
	os.Remove(tok)

	// LUKS1
	g.ok("l1_xts_sha256.img", pass, args(l1, []string{"--cipher", "aes-xts-plain64", "--key-size", "512", "--hash", "sha256"}, fastPBKDF2), okOpts{})
	g.ok("l1_cbcessiv_sha1.img", pass, args(l1, []string{"--cipher", "aes-cbc-essiv:sha256", "--key-size", "256", "--hash", "sha1"}, fastPBKDF2), okOpts{})
	g.ok("l1_cbcplain64_sha512.img", pass, args(l1, []string{"--cipher", "aes-cbc-plain64", "--key-size", "192", "--hash", "sha512"}, fastPBKDF2), okOpts{})
	g.ok("l1_xtsplain.img", pass, args(l1, []string{"--cipher", "aes-xts-plain", "--key-size", "256", "--hash", "sha256"}, fastPBKDF2), okOpts{})
	_, key, _ = g.ok("l1_multikey.img", pass, args(l1, []string{"--hash", "sha256"}, fastPBKDF2), okOpts{extraPW: [][]byte{[]byte("second")},
		extraArgs: [][]string{fastPBKDF2}})
	g.add("l1_multikey.img", "ok", []byte("second"), kv{"key=" + hex.EncodeToString(key), "slot_used=1", "version=1"})
	g.add("l1_multikey.img", "nokey", []byte("wrong"), nil)

	// unsupported ciphers and features (the host kernel may lack serpent and twofish, so
	// these are AES headers edited)
	g.synth("l2_serpent.img", "unsupported", luks.Rewriting{Edit: set([]string{"segments", "0"}, "encryption", "serpent-xts-plain64")}, nil)
	luks1Edit := func(name string, fmtArgs []string, off int64, data []byte, expect string) {
		p := g.format(name, pass, args(l1, fmtArgs, fastPBKDF2)...)
		check(image.WriteAt(p, off, data))
		g.add(name, expect, pass, nil)
	}
	pad := func(s string) []byte { b := make([]byte, 32); copy(b, s); return b }
	luks1Edit("l1_twofish.img", []string{"--cipher", "aes-cbc-essiv:sha256", "--key-size", "256"}, 8, pad("twofish"), "unsupported")
	luks1Edit("l1_ripemd.img", []string{"--hash", "sha256"}, 72, pad("ripemd160"), "unsupported")
	luks1Edit("l1_bad_slot_state.img", []string{"--hash", "sha256"}, 208+48, []byte{0x12, 0x34, 0x56, 0x78}, "format")

	g.synth("l2_reencrypt_req.img", "unsupported", luks.Rewriting{Edit: set([]string{"config"}, "requirements",
		map[string]any{"mandatory": []any{"online-reencrypt-v2"}})}, nil)
	integrity := func(t string) map[string]any {
		return map[string]any{"type": t, "journal_encryption": "none", "journal_integrity": "none"}
	}
	g.synth("l2_integrity.img", "unsupported", luks.Rewriting{Edit: set([]string{"segments", "0"}, "integrity", integrity("hmac(sha256)"))}, nil)
	g.synth("l2_integrity_none.img", "ok", luks.Rewriting{Edit: set([]string{"segments", "0"}, "integrity", integrity("none"))}, kv{"version=2"})
	g.synth("l2_two_segments.img", "unsupported", luks.Rewriting{Edit: func(md map[string]any) {
		s0 := luks.Obj(md, "segments", "0")
		s1 := map[string]any{}
		for k, v := range s0 {
			s1[k] = v
		}
		s0["size"] = "1048576"
		s1["offset"] = fmt.Sprint(num(s1["offset"]) + 1048576)
		luks.Obj(md, "segments")["1"] = s1
	}}, nil)
	g.synth("l2_unknown_kdf.img", "nokey", luks.Rewriting{Edit: set([]string{"keyslots", "0", "kdf"}, "type", "scrypt")}, nil)
	g.synth("l2_bad_iv_tweak.img", "format", luks.Rewriting{Edit: func(md map[string]any) {
		s := luks.Obj(md, "segments", "0")
		s["sector_size"], s["iv_tweak"] = 4096, "1"
	}}, nil)
	g.synth("l2_bad_offset.img", "format", luks.Rewriting{Edit: set([]string{"segments", "0"}, "offset", "4096")}, nil)
	g.synth("l2_area_oob.img", "format", luks.Rewriting{Edit: set([]string{"keyslots", "0", "area"}, "offset", "999999999999")}, nil)
	g.synth("l2_json_dupkey.img", "format", luks.Rewriting{Raw: []byte(`{"config":{"json_size":"12288","json_size":"12288"}}`)}, nil)
	g.synth("l2_json_garbage.img", "format", luks.Rewriting{Raw: []byte(`{"config":`)}, nil)
	g.synth("l2_json_deep.img", "format", luks.Rewriting{Raw: []byte(strings.Repeat("[", 40) + strings.Repeat("]", 40))}, nil)

	// iv_tweak is honoured (in 512-byte units, also with 4K sectors)
	p = g.format("l2_iv_tweak.img", pass, args(l2, []string{"--sector-size", "4096"}, pbkdf2)...)
	key = volumeKey(p, pass)
	check(luks.RewriteJSON(p, set([]string{"segments", "0"}, "iv_tweak", "2048")))
	in = payloadInfo(p)
	in.ptSHA = writePayload(p, in, key, "tweak")
	g.add("l2_iv_tweak.img", "ok", pass, append(kv{"key=" + hex.EncodeToString(key)}, in.kv(true)...))

	// header redundancy
	p, _, _ = g.ok("l2_primary_corrupt.img", pass, args(l2, pbkdf2), okOpts{})
	check(luks.Corrupt(p, 4096+10, 16)) // the primary's JSON: its checksum fails, the secondary is used
	p, _, _ = g.ok("l2_primary_magic_gone.img", pass, args(l2, pbkdf2), okOpts{})
	check(luks.Corrupt(p, 0, 6))
	p, _, _ = g.ok("l2_secondary_corrupt.img", pass, args(l2, pbkdf2), okOpts{})
	check(luks.Corrupt(p, 16384+4096+10, 16))
	p = g.format("l2_both_corrupt.img", pass, args(l2, pbkdf2)...)
	check(luks.Corrupt(p, 4096+10, 16))
	check(luks.Corrupt(p, 16384+4096+10, 16))
	g.add("l2_both_corrupt.img", "format", pass, nil)

	// a newer secondary (an interrupted update) wins
	p, _, _ = g.ok("l2_newer_secondary.img", pass, args(l2, []string{"--label", "old"}, pbkdf2), okOpts{})
	label := "new"
	check(luks.Rewrite(p, luks.Rewriting{Secondary: true, SeqBump: 5, Label: &label}))
	g.manifest[len(g.manifest)-1] += " label=new"

	// not LUKS at all
	check(image.Sparse(g.path("zero.img"), 1<<20))
	g.add("zero.img", "format", pass, nil)

	check(os.WriteFile(g.path("manifest.txt"), []byte(strings.Join(g.manifest, "\n")+"\n"), 0o644))
	fmt.Printf("%d test cases written to %s\n", len(g.manifest), g.path("manifest.txt"))
	return nil
}
