package analyze

import (
	"strings"
	"testing"
)

func TestLinkedSymbol(t *testing.T) {
	const output = `  47a740 T example.com/vuln.Parse
  47a760 T example.com/vuln.(*Decoder).Decode
  47a780 T example.com/vuln.Map[go.shape.int,go.shape.string]
  47a7a0 T example.com/vuln.(*List[go.shape.int]).Push
  47a7c0 T example.com/other.Format
  4981d8 R example.com/vuln.Table
         U example.com/vuln.Missing
`
	functions, err := textSymbols(strings.NewReader(output), map[string]bool{"example.com/vuln": true})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		symbol string
		want   bool
	}{
		{name: "a kept function is linked", symbol: "Parse", want: true},
		{name: "a method with a pointer receiver is linked by its type name", symbol: "Decoder.Decode", want: true},
		{name: "an instantiated generic function is linked by its generic name", symbol: "Map", want: true},
		{name: "a method of an instantiated generic type is linked by its generic name", symbol: "List.Push", want: true},
		{name: "a function with the same name in another package is not linked", symbol: "Format", want: false},
		{name: "a data symbol is not linked", symbol: "Table", want: false},
		{name: "an undefined symbol is not linked", symbol: "Missing", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := linkedSymbol(functions, "example.com/vuln", tt.symbol)

			if got != tt.want {
				t.Errorf("linkedSymbol(%q) = %t, want %t", tt.symbol, got, tt.want)
			}
		})
	}
}
