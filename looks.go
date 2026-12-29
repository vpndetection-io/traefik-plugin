package vpndetection

// looks are the characters that a server can read as each ASCII one an escape or a step out is written with: every one that
// Unicode's NFKC turns into it, and for a slash and a backslash what Windows does.
var looks = map[string]string{
	" ":  "\u00a0\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000",
	".":  "\u2024\ufe52\uff0e",
	"/":  "\u2044\u2215\uff0f",
	"\\": "\u00a5\u20a9\u2216\ufe68\uff3c\uffe5\uffe6",
	";":  "\u037e\ufe14\ufe54\uff1b",
	"?":  "\ufe16\ufe56\uff1f",
	"#":  "\ufe5f\uff03",
	"%":  "\ufe6a\uff05",
	"0":  "\u2070\u2080\u24ea\uff10\U0001d7ce\U0001d7d8\U0001d7e2\U0001d7ec\U0001d7f6\U0001fbf0",
	"1":  "\u00b9\u2081\u2460\uff11\U0001d7cf\U0001d7d9\U0001d7e3\U0001d7ed\U0001d7f7\U0001fbf1",
	"2":  "\u00b2\u2082\u2461\uff12\U0001d7d0\U0001d7da\U0001d7e4\U0001d7ee\U0001d7f8\U0001fbf2",
	"3":  "\u00b3\u2083\u2462\uff13\U0001d7d1\U0001d7db\U0001d7e5\U0001d7ef\U0001d7f9\U0001fbf3",
	"4":  "\u2074\u2084\u2463\uff14\U0001d7d2\U0001d7dc\U0001d7e6\U0001d7f0\U0001d7fa\U0001fbf4",
	"5":  "\u2075\u2085\u2464\uff15\U0001d7d3\U0001d7dd\U0001d7e7\U0001d7f1\U0001d7fb\U0001fbf5",
	"6":  "\u2076\u2086\u2465\uff16\U0001d7d4\U0001d7de\U0001d7e8\U0001d7f2\U0001d7fc\U0001fbf6",
	"7":  "\u2077\u2087\u2466\uff17\U0001d7d5\U0001d7df\U0001d7e9\U0001d7f3\U0001d7fd\U0001fbf7",
	"8":  "\u2078\u2088\u2467\uff18\U0001d7d6\U0001d7e0\U0001d7ea\U0001d7f4\U0001d7fe\U0001fbf8",
	"9":  "\u2079\u2089\u2468\uff19\U0001d7d7\U0001d7e1\U0001d7eb\U0001d7f5\U0001d7ff\U0001fbf9",
	"a": "\u00aa\u1d2c\u1d43\u2090\u24b6\u24d0\uff21\uff41\U0001d400\U0001d41a\U0001d434\U0001d44e" +
		"\U0001d468\U0001d482\U0001d49c\U0001d4b6\U0001d4d0\U0001d4ea\U0001d504\U0001d51e\U0001d538" +
		"\U0001d552\U0001d56c\U0001d586\U0001d5a0\U0001d5ba\U0001d5d4\U0001d5ee\U0001d608\U0001d622" +
		"\U0001d63c\U0001d656\U0001d670\U0001d68a\U0001f130",
	"b": "\u1d2e\u1d47\u212c\u24b7\u24d1\uff22\uff42\U0001d401\U0001d41b\U0001d435\U0001d44f\U0001d469" +
		"\U0001d483\U0001d4b7\U0001d4d1\U0001d4eb\U0001d505\U0001d51f\U0001d539\U0001d553\U0001d56d" +
		"\U0001d587\U0001d5a1\U0001d5bb\U0001d5d5\U0001d5ef\U0001d609\U0001d623\U0001d63d\U0001d657" +
		"\U0001d671\U0001d68b\U0001f131",
	"c": "\u1d9c\u2102\u212d\u216d\u217d\u24b8\u24d2\ua7f2\uff23\uff43\U0001d402\U0001d41c\U0001d436" +
		"\U0001d450\U0001d46a\U0001d484\U0001d49e\U0001d4b8\U0001d4d2\U0001d4ec\U0001d520\U0001d554" +
		"\U0001d56e\U0001d588\U0001d5a2\U0001d5bc\U0001d5d6\U0001d5f0\U0001d60a\U0001d624\U0001d63e" +
		"\U0001d658\U0001d672\U0001d68c\U0001f12b\U0001f132",
	"d": "\u1d30\u1d48\u2145\u2146\u216e\u217e\u24b9\u24d3\uff24\uff44\U0001d403\U0001d41d\U0001d437" +
		"\U0001d451\U0001d46b\U0001d485\U0001d49f\U0001d4b9\U0001d4d3\U0001d4ed\U0001d507\U0001d521" +
		"\U0001d53b\U0001d555\U0001d56f\U0001d589\U0001d5a3\U0001d5bd\U0001d5d7\U0001d5f1\U0001d60b" +
		"\U0001d625\U0001d63f\U0001d659\U0001d673\U0001d68d\U0001f133",
	"e": "\u1d31\u1d49\u2091\u212f\u2130\u2147\u24ba\u24d4\uff25\uff45\U0001d404\U0001d41e\U0001d438" +
		"\U0001d452\U0001d46c\U0001d486\U0001d4d4\U0001d4ee\U0001d508\U0001d522\U0001d53c\U0001d556" +
		"\U0001d570\U0001d58a\U0001d5a4\U0001d5be\U0001d5d8\U0001d5f2\U0001d60c\U0001d626\U0001d640" +
		"\U0001d65a\U0001d674\U0001d68e\U0001f134",
	"f": "\u1da0\u2131\u24bb\u24d5\ua7f3\uff26\uff46\U0001d405\U0001d41f\U0001d439\U0001d453\U0001d46d" +
		"\U0001d487\U0001d4bb\U0001d4d5\U0001d4ef\U0001d509\U0001d523\U0001d53d\U0001d557\U0001d571" +
		"\U0001d58b\U0001d5a5\U0001d5bf\U0001d5d9\U0001d5f3\U0001d60d\U0001d627\U0001d641\U0001d65b" +
		"\U0001d675\U0001d68f\U0001f135",
	"u": "\u1d41\u1d58\u1d64\u24ca\u24e4\uff35\uff55\U0001d414\U0001d42e\U0001d448\U0001d462\U0001d47c" +
		"\U0001d496\U0001d4b0\U0001d4ca\U0001d4e4\U0001d4fe\U0001d518\U0001d532\U0001d54c\U0001d566" +
		"\U0001d580\U0001d59a\U0001d5b4\U0001d5ce\U0001d5e8\U0001d602\U0001d61c\U0001d636\U0001d650" +
		"\U0001d66a\U0001d684\U0001d69e\U0001f144",
}

// lookAlikes is what each of them reads as.
var lookAlikes = readAs(looks)

func readAs(looks map[string]string) map[rune]string {
	read := map[rune]string{'\u2025': "..", '\ufe30': "..", '\u2047': "??", '\u2048': "?!", '\u3255': "25"}
	// Characters that show nothing, which a server may drop.
	for _, unseen := range "\u00ad\u034f\u061c\u180e\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff" {
		read[unseen] = "\x00"
	}
	for control := rune(0x80); control < 0xa0; control++ {
		read[control] = "\x00"
	}
	for same, letters := range looks {
		for _, letter := range letters {
			read[letter] = same
		}
	}
	return read
}
