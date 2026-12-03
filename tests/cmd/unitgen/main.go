// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Command unitgen makes the inputs of the C unit tests in tests/unit. Expected values come
// from implementations independent of WinLUKS' C code: cryptsetup for headers and keys, Go's
// AES with golang.org/x/crypto's XTS for ciphertext.
//
//	unitgen crypto-vectors [SEED]  sector-cipher vectors for luks_crypto_test (stdout)
//	unitgen selftest               luks/src/common/luks_selftest_vectors.h (stdout)
//	unitgen luks-images DIR        LUKS images and manifest.txt for luks_user_test
package main

import (
	"fmt"
	"os"
	"strconv"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "crypto-vectors":
		seed := uint64(1234)
		if len(os.Args) > 2 {
			if seed, err = strconv.ParseUint(os.Args[2], 10, 64); err != nil {
				usage()
			}
		}
		err = cryptoVectors(os.Stdout, seed)
	case "selftest":
		err = selftestHeader(os.Stdout)
	case "luks-images":
		if len(os.Args) != 3 {
			usage()
		}
		err = luksImages(os.Args[2])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "unitgen:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, "usage: unitgen crypto-vectors [SEED] | selftest | luks-images DIR\n")
	os.Exit(2)
}
