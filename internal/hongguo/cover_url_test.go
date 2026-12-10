package hongguo

import "testing"

func TestDisplayableCoverURL(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "fqnovelpic novel-pic HEIC rewrites to unsigned JPEG",
			in:   "https://p3-reading-sign.fqnovelpic.com/novel-pic/77d92f5332146d6c4bc9833cacc23ea0~tplv-81nmtwyey9-superreso-aifit:600:0.heic?lk3s=ae45642e&x-expires=1802085609&x-signature=dC2Voh4giHbzcyrUQvTc9IWfOY8%3D",
			want: "https://p3-novel.byteimg.com/novel-pic/77d92f5332146d6c4bc9833cacc23ea0~tplv-shrink:640:0.jpeg",
		},
		{
			name: "byteimg HEIC outside novel-pic swaps extension",
			in:   "https://p6-novel-sign.byteimg.com/other-pic/abc.heic?lk3s=ae45642e",
			want: "https://p6-novel-sign.byteimg.com/other-pic/abc.jpeg?lk3s=ae45642e",
		},
		{
			name: "other host HEIC is dropped",
			in:   "https://img.example.com/poster.heic",
			want: "",
		},
		{
			name: "plain JPEG passes through",
			in:   "https://p3-reading-sign.fqnovelpic.com/novel-pic/abc~tplv-81nmtwyey9-superreso-aifit:600:0.jpeg?lk3s=ae45642e",
			want: "https://p3-reading-sign.fqnovelpic.com/novel-pic/abc~tplv-81nmtwyey9-superreso-aifit:600:0.jpeg?lk3s=ae45642e",
		},
		{
			name: "non-http URL is dropped",
			in:   "ftp://example.com/poster.heic",
			want: "",
		},
		{
			name: "empty is empty",
			in:   "",
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := displayableCoverURL(tc.in); got != tc.want {
				t.Fatalf("displayableCoverURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
