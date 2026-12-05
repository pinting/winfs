/*
 * clang.c - Standalone C lexer equivalent to Dick Grune's clang.l for sim_c.
 * Allows building sim_c directly with gcc/cc without requiring flex.
 */

#include	<ctype.h>
#include	<stdio.h>
#include	<string.h>

#include	"global.h"
#include	"options.h"
#include	"token.h"
#include	"properties.h"
#include	"idf.h"
#include	"lex.h"
#include	"lang.h"

/* General language front end data */
Token lex_token;
size_t lex_nl_cnt;
size_t lex_tk_cnt;
size_t lex_non_ASCII_cnt;

FILE *yyin = NULL;
static char yytext_buf[4096];
char *yytext = yytext_buf;

static int in_comment = 0;
static int at_bol = 1;
static int pushback_buf[16];
static int pushback_top = 0;

static int next_ch(void) {
	if (pushback_top > 0) {
		return pushback_buf[--pushback_top];
	}
	if (!yyin) return EOF;
	return fgetc(yyin);
}

static void unget_ch(int c) {
	if (c != EOF && pushback_top < (int)(sizeof(pushback_buf) / sizeof(pushback_buf[0]))) {
		pushback_buf[pushback_top++] = c;
	}
}

/* Data for module idf */
static const struct idf ppcmd[] = {
	{"define",	META('d')},
	{"else",	META('e')},
	{"endif",	META('E')},
	{"if",		META('i')},
	{"ifdef",	META('I')},
	{"ifndef",	META('x')},
	{"include",	MTCT('I')},
	{"line",	META('l')},
	{"undef",	META('u')}
};

static const struct idf reserved[] = {
	{"auto",	NORM('a')},
	{"break",	NORM('b')},
	{"case",	NORM('c')},
	{"char",	NORM('C')},
	{"continue",	CTRL('C')},
	{"default",	NORM('d')},
	{"do",		NORM('D')},
	{"double",	CTRL('D')},
	{"else",	NORM('e')},
	{"enum",	NORM('E')},
	{"extern",	CTRL('E')},
	{"float",	NORM('f')},
	{"for",		NORM('F')},
	{"goto",	NORM('g')},
	{"if",		NORM('i')},
	{"int",		NORM('I')},
	{"long",	NORM('l')},
	{"register",	No_Token},
	{"return",	NORM('r')},
	{"short",	NORM('s')},
	{"sizeof",	NORM('S')},
	{"static",	CTRL('S')},
	{"struct",	META('s')},
	{"switch",	META('S')},
	{"typedef",	NORM('t')},
	{"union",	NORM('u')},
	{"unsigned",	NORM('U')},
	{"void",	No_Token},
	{"while",	NORM('w')}
};

static Token idf2token(int hashing) {
	Token tk = Idf_In_List(yytext, reserved, sizeof reserved, IDF);
	if (Token_EQ(tk, IDF) && hashing) {
		tk = Idf_Hashed(yytext);
	}
	return tk;
}

/* Token sets for properties module */
static const Token Non_Finals[] = {
	IDF,
	NORM('{'),
	NORM('('),
	NORM('a'),
	NORM('b'),
	NORM('c'),
	NORM('C'),
	CTRL('C'),
	NORM('d'),
	NORM('D'),
	CTRL('D'),
	NORM('E'),
	CTRL('E'),
	NORM('f'),
	NORM('F'),
	NORM('g'),
	NORM('i'),
	NORM('I'),
	NORM('l'),
	NORM('r'),
	NORM('s'),
	CTRL('S'),
	META('s'),
	META('S'),
	NORM('t'),
	NORM('u'),
	NORM('U'),
	NORM('w'),
	No_Token
};

static const Token Non_Initials[] = {
	NORM(')'),
	NORM('}'),
	NORM(';'),
	No_Token
};

static const Token Openers[] = {
	NORM('{'),
	NORM('('),
	NORM('['),
	No_Token
};

static const Token Closers[] = {
	NORM('}'),
	NORM(')'),
	NORM(']'),
	No_Token
};

void Init_Language(void) {
	Subject = "C programs";
	Init_Language_Properties(Non_Finals, Non_Initials, Openers, Closers);
}

void yystart(void) {
	in_comment = 0;
	at_bol = 1;
	pushback_top = 0;
	yytext_buf[0] = '\0';
}

static int is_layout(int c) {
	return c == ' ' || c == '\t' || c == '\r' || c == '\f';
}

static int is_idf_start(int c) {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static int is_idf_cont(int c) {
	return is_idf_start(c) || (c >= '0' && c <= '9');
}

static int is_hex(int c) {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static void set_yytext_char(int c) {
	yytext_buf[0] = (char)c;
	yytext_buf[1] = '\0';
}

int yylex(void) {
	for (;;) {
		int c = next_ch();
		if (c == EOF) {
			yytext_buf[0] = '\0';
			return 0;
		}

		if (in_comment) {
			if (c == '\n') {
				at_bol = 1;
				set_yytext_char(c);
				return_eol();
			}
			if (c == '*') {
				int c2 = next_ch();
				if (c2 == '/') {
					in_comment = 0;
					at_bol = 0;
					continue;
				}
				unget_ch(c2);
			}
			at_bol = 0;
			continue;
		}

		/* Comment start /* */
		if (c == '/') {
			int c2 = next_ch();
			if (c2 == '*') {
				in_comment = 1;
				at_bol = 0;
				continue;
			}
			if (c2 == '/') {
				/* MSComment: //[^\n]* */
				while ((c2 = next_ch()) != EOF && c2 != '\n') {}
				unget_ch(c2);
				at_bol = 0;
				continue;
			}
			unget_ch(c2);
		}

		/* String literal "..." */
		if (c == '"') {
			size_t len = 0;
			yytext_buf[len++] = '"';
			int closed = 0;
			while ((c = next_ch()) != EOF) {
				if (c == '\n') {
					unget_ch(c);
					break;
				}
				if (len < sizeof(yytext_buf) - 2) yytext_buf[len++] = (char)c;
				if (c == '\\') {
					int esc = next_ch();
					if (esc == EOF) break;
					if (len < sizeof(yytext_buf) - 2) yytext_buf[len++] = (char)esc;
					continue;
				}
				if (c == '"') {
					closed = 1;
					break;
				}
			}
			yytext_buf[len] = '\0';
			at_bol = 0;
			if (closed) {
				return_ch(STR);
			}
			/* Unclosed string fallback: treat opening quote as ASCII95 */
			for (size_t k = len; k > 1; k--) {
				/* simple fallback if unclosed quote hits EOF/newline */
			}
			return_ch('"');
		}

		/* Character literal '...' */
		if (c == '\'') {
			size_t len = 0;
			yytext_buf[len++] = '\'';
			int closed = 0;
			while ((c = next_ch()) != EOF) {
				if (c == '\n') {
					unget_ch(c);
					break;
				}
				if (len < sizeof(yytext_buf) - 2) yytext_buf[len++] = (char)c;
				if (c == '\\') {
					int esc = next_ch();
					if (esc == EOF) break;
					if (len < sizeof(yytext_buf) - 2) yytext_buf[len++] = (char)esc;
					continue;
				}
				if (c == '\'' && len > 2) {
					closed = 1;
					break;
				}
			}
			yytext_buf[len] = '\0';
			at_bol = 0;
			if (closed) {
				return_ch('\'');
			}
			return_ch('\'');
		}

		/* Preprocessor line at beginning of line: ^#{Layout}*... */
		if (at_bol && c == '#') {
			char buf[256];
			size_t len = 0;
			buf[len++] = '#';
			int c2;
			while ((c2 = next_ch()) != EOF && is_layout(c2)) {
				if (len < sizeof(buf) - 1) buf[len++] = (char)c2;
			}
			if (is_idf_start(c2)) {
				size_t idf_off = len;
				buf[len++] = (char)c2;
				while ((c2 = next_ch()) != EOF && is_idf_cont(c2)) {
					if (len < sizeof(buf) - 1) buf[len++] = (char)c2;
				}
				buf[len] = '\0';
				unget_ch(c2);
				at_bol = 0;
				if (strcmp(buf + idf_off, "include") == 0) {
					while ((c2 = next_ch()) != EOF && c2 != '\n') {}
					unget_ch(c2);
					continue;
				}
				snprintf(yytext_buf, sizeof(yytext_buf), "%s", buf);
				return_tk(Idf_In_List(buf + idf_off, ppcmd, sizeof ppcmd, NORM('#')));
			}
			/* Not #idf: pushback or emit '#' */
			if (len == 1) {
				unget_ch(c2);
				at_bol = 0;
				set_yytext_char('#');
				return_ch('#');
			}
			unget_ch(c2);
			at_bol = 0;
			set_yytext_char('#');
			return_ch('#');
		}

		/* Numeral: (0x)?{HexDigit}+("l"|"L")? */
		if (isdigit((unsigned char)c)) {
			size_t len = 0;
			yytext_buf[len++] = (char)c;
			int c2 = next_ch();
			if (c == '0' && c2 == 'x') {
				int c3 = next_ch();
				if (is_hex(c3)) {
					yytext_buf[len++] = 'x';
					yytext_buf[len++] = (char)c3;
					while ((c3 = next_ch()) != EOF && is_hex(c3)) {
						if (len < sizeof(yytext_buf) - 3) yytext_buf[len++] = (char)c3;
					}
					if (c3 == 'l' || c3 == 'L') {
						yytext_buf[len++] = (char)c3;
					} else {
						unget_ch(c3);
					}
					yytext_buf[len] = '\0';
					at_bol = 0;
					return_tk(IDF);
				}
				unget_ch(c3);
				unget_ch(c2);
			} else {
				unget_ch(c2);
				while ((c2 = next_ch()) != EOF && is_hex(c2)) {
					if (len < sizeof(yytext_buf) - 3) yytext_buf[len++] = (char)c2;
				}
				if (c2 == 'l' || c2 == 'L') {
					yytext_buf[len++] = (char)c2;
				} else {
					unget_ch(c2);
				}
				yytext_buf[len] = '\0';
				at_bol = 0;
				return_tk(IDF);
			}
			yytext_buf[len] = '\0';
			at_bol = 0;
			return_tk(IDF);
		}

		/* Identifier / Keyword */
		if (is_idf_start(c)) {
			size_t len = 0;
			yytext_buf[len++] = (char)c;
			int c2;
			while ((c2 = next_ch()) != EOF && is_idf_cont(c2)) {
				if (len < sizeof(yytext_buf) - 2) yytext_buf[len++] = (char)c2;
			}
			yytext_buf[len] = '\0';
			int is_call = (c2 == '(');
			unget_ch(c2);
			at_bol = 0;
			Token tk = idf2token(is_call && Is_Set_Option('F'));
			if (!Token_EQ(tk, No_Token)) {
				return_tk(tk);
			}
			continue;
		}

		if (c == ';') {
			at_bol = 0;
			if (Is_Set_Option('f')) {
				set_yytext_char(';');
				return_ch(';');
			}
			continue;
		}

		if (c == '\n') {
			at_bol = 1;
			set_yytext_char('\n');
			return_eol();
		}

		if (is_layout(c)) {
			at_bol = 0;
			continue;
		}

		at_bol = 0;
		if (c >= 040 && c <= 0176) {
			set_yytext_char(c);
			return_ch(c);
		}

		lex_non_ASCII_cnt++;
	}
}
