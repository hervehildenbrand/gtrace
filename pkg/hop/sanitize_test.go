package hop

import "testing"

func TestCleanText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "strips escape and preserves Unicode",
			in:   "Paris\x1b[31mX",
			want: "Paris[31mX",
		},
		{
			name: "preserves Latin accents",
			in:   "São Paulo",
			want: "São Paulo",
		},
		{
			name: "preserves CJK characters",
			in:   "東京",
			want: "東京",
		},
		{
			name: "strips C0 DEL and C1 control runes",
			in:   "a\x00b\x07c\td\ne\rf\x1fg\x7fh\u0080i\u009bj\u009fk",
			want: "abcdefghijk",
		},
		{
			name: "empty string",
			in:   "",
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CleanText(tt.in); got != tt.want {
				t.Errorf("CleanText(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
