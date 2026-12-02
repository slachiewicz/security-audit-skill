package core

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestParseTypesAndKeyOrder(t *testing.T) {
	v, err := Parse([]byte(` {"b":[1,2.50,-0,1e3,true,false,null,"x"],"a":{},"10":0,"2":0,"b2":""} `), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	o := v.(*Object)
	if got := strings.Join(o.Keys, ","); got != "b,a,10,2,b2" {
		t.Errorf("keys keep their first-appearance order, got %s", got)
	}
	items := o.Get("b").([]any)
	if n := items[1].(Number); n.F != 2.5 || n.Raw != "2.50" {
		t.Errorf("number %+v", n)
	}
	if items[4] != true || items[5] != false || items[6] != nil || items[7] != "x" {
		t.Errorf("literals %v", items)
	}
	if o.Get("nope") != Undefined || Get("text", "k") != Undefined || Get(nil, "k") != Undefined {
		t.Error("a missing property must read as Undefined")
	}
}

func TestParseRepeatedKeysTheLastWinsAndIsReported(t *testing.T) {
	v, err := Parse([]byte(`{"a":1,"b":2,"a":3,"b":4}`), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	o := v.(*Object)
	if !o.HasDup || o.Dup != "a" || o.Vals["a"].(Number).F != 3 || len(o.Keys) != 2 {
		t.Errorf("%+v", o)
	}
	v, _ = Parse([]byte(`{"a":1}`), Limits{})
	if v.(*Object).HasDup {
		t.Error("no repeated key")
	}
}

func TestParseRejectsWhatIsNotOneJSONValue(t *testing.T) {
	for _, text := range []string{
		``, ` `, `[`, `]`, `{`, `[1,]`, `{"a":1,}`, `{"a"}`, `{1:2}`, `[1 2]`, `[,1]`, `[1,,2]`, `[] []`, `[] x`, `1 2`, `01`, `1.`, `.5`, `+1`, `-`, `1e`,
		`NaN`, `nul`, `[trueish]`, `'a'`, `"a`, "\"a\tb\"", `"\x"`, `"\u12"`, "\ufeff[]", "[\v]", "[ ]",
		`"\ud800"`, `"\udc00"`, `"\ud83dA"`, `{"\ud800":1}`, "\"\xff\"", "\"\xed\xa0\x80\"",
	} {
		if _, err := Parse([]byte(text), Limits{}); !errors.Is(err, ErrSyntax) {
			t.Errorf("%q: got %v", text, err)
		}
	}
	for _, text := range []string{`null`, `"x"`, `0`, `[]`, `{}`, "\t\r\n []\n", `"😀"`, `-0.5E+3`, `[1e999,-1e999]`} {
		if _, err := Parse([]byte(text), Limits{}); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
	v, _ := Parse([]byte(`[1e999]`), Limits{})
	if !math.IsInf(v.([]any)[0].(Number).F, 1) {
		t.Error("a number out of range is an infinity")
	}
	if IsInteger(v.([]any)[0]) {
		t.Error("an infinity is not an integer")
	}
}

func TestParseLimits(t *testing.T) {
	lim := Limits{Depth: 3, Items: 2, TopItems: 4, Fields: 2, Values: 8}
	for _, c := range []struct{ name, text, want string }{
		{"depth ok", `[[[]]]`, ""},
		{"depth over", `[[[[]]]]`, "nesting depth limit 3"},
		{"depth over in objects", `{"a":{"a":{"a":{}}}}`, "nesting depth limit 3"},
		{"depth over before a syntax error", `[[[[x`, "nesting depth limit 3"},
		{"items ok", `[[1,2]]`, ""},
		{"items over", `[[1,2,3]]`, "2 item array limit"},
		{"top items ok", `[1,2,3,4]`, ""},
		{"top items over", `[1,2,3,4,5]`, "4 item array limit"},
		{"fields ok", `{"a":1,"b":2}`, ""},
		{"fields over", `{"a":1,"b":2,"c":3}`, "2 field object limit"},
		{"repeated names count", `{"a":1,"a":2,"a":3}`, "2 field object limit"},
		{"values ok", `[[1,2],[3,4]]`, ""},
		{"values over", `[[1,2],[3,4],[5,6]]`, "8 total value limit"},
		{"names are not values", `{"a":[1,2],"b":[1,2]}`, ""},
	} {
		_, err := Parse([]byte(c.text), lim)
		var limit LimitError
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (!errors.As(err, &limit) || !strings.Contains(limit.Error(), c.want)):
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	// Without limits a long array is fine; the top-level bound applies only to
	// the top level.
	if _, err := Parse([]byte("["+strings.Repeat("0,", 5000)+"0]"), Limits{}); err != nil {
		t.Error(err)
	}
	if _, err := Parse([]byte(`[[1,2,3]]`), Limits{Items: 2, TopItems: 100}); err == nil {
		t.Error("a nested array is bounded by Items, not TopItems")
	}
	if _, err := Parse([]byte(`[1,2,3]`), Limits{Items: 2, TopItems: 100}); err != nil {
		t.Error(err)
	}
}

func TestParseHostileDepthStaysCheap(t *testing.T) {
	text := strings.Repeat("[", 2_000_000)
	if _, err := Parse([]byte(text), Limits{Depth: 64}); err == nil {
		t.Fatal("accepted")
	}
}

func TestMarshalKeepsOrderAndNumbers(t *testing.T) {
	in := "{\n  \"z\": [],\n  \"a\": {},\n  \"n\": [\n    1,\n    2.50,\n    1e3,\n    -0\n  ],\n  \"s\": \"a\\\"b\\\\ \\u0000 \\n é<>&\u2028\",\n  \"t\": [\n    true,\n    false,\n    null\n  ],\n  \"2\": 1\n}\n"
	v, err := Parse([]byte(in), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(Marshal(v)); got != in {
		t.Errorf("got:\n%s\nwant:\n%s", got, in)
	}
}

func TestEqualAndTypeName(t *testing.T) {
	parse := func(s string) any { v, _ := Parse([]byte(s), Limits{}); return v }
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{`{"a":1,"b":[1,2]}`, `{"b":[1,2],"a":1.0}`, true},
		{`{"a":1}`, `{"a":1,"b":2}`, false},
		{`[1,2]`, `[2,1]`, false},
		{`"1"`, `1`, false},
		{`null`, `false`, false},
		{`[]`, `{}`, false},
	} {
		if got := Equal(parse(c.a), parse(c.b)); got != c.want {
			t.Errorf("Equal(%s, %s) = %v", c.a, c.b, got)
		}
	}
	if Equal(nil, Undefined) || !Equal(Undefined, Undefined) {
		t.Error("null and undefined differ")
	}
	for in, want := range map[string]string{`null`: "null", `true`: "boolean", `1`: "number", `"x"`: "string", `[]`: "array", `{}`: "object"} {
		if got := TypeName(parse(in)); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if TypeName(Undefined) != "undefined" {
		t.Error("undefined")
	}
	for _, raw := range []string{"0", "3", "1000000000000000", "9007199254740991"} {
		if !IsInteger(Number{F: 1, Raw: raw}) {
			t.Errorf("%s", raw)
		}
	}
	for _, raw := range []string{"-3", "-0", "1.0", "1e0", "1E0", "10e-1", "1.0e+0", "0.5", "9007199254740992", "18446744073709551616", "1e999", ""} {
		if IsInteger(Number{F: 1, Raw: raw}) {
			t.Errorf("%s accepted", raw)
		}
	}
	for _, v := range []any{Number{F: 1.5, Raw: "1.5"}, Number{F: math.Inf(1), Raw: "1e999"}, "1", nil} {
		if IsInteger(v) {
			t.Errorf("%v", v)
		}
	}
}

func TestFirstDuplicate(t *testing.T) {
	for _, c := range []struct{ text, loc, key string }{
		{`{"a":1}`, "", ""},
		{`[{"a":1,"a":2}]`, "$[0]", "a"},
		{`{"x":[{"b":1},{"y":{"c":1,"c":2}}]}`, "$.x[1].y", "c"},
		{`{"a b":{"k":1,"k":2}}`, `$["a b"]`, "k"},
		{`[{"a\u001b":{"k":1,"k":2}}]`, `$[0]["a\u001b"]`, "k"},
		{`{"a":1,"a":2,"b":{"c":1,"c":2}}`, "$", "a"},
	} {
		v, err := Parse([]byte(c.text), Limits{})
		if err != nil {
			t.Fatal(err)
		}
		loc, key, dup := FirstDuplicate(v)
		if dup != (c.key != "") || loc != c.loc || key != c.key {
			t.Errorf("%s: got %q %q %v", c.text, loc, key, dup)
		}
	}
	if got := DuplicateMessage("$[0]", "a\u001b"); got != `$[0]: repeats object key "a\u001b"` {
		t.Error(got)
	}
}
