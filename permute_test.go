package sphincs

import (
	"encoding/binary"
	"go/build"
	"testing"
)

// permuteRefLE is the little-endian reference definition of chachaPermute:
// bytes are loaded and stored as little-endian uint32 words around doRounds.
func permuteRefLE(buf *[64]byte) {
	var x [16]uint32
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(buf[4*i:])
	}
	doRounds(&x)
	for i := range x {
		binary.LittleEndian.PutUint32(buf[4*i:], x[i])
	}
}

// TestPermuteMatchesLittleEndianReference pins the selected chachaPermute to
// the little-endian reference definition on little-endian hosts.
func TestPermuteMatchesLittleEndianReference(t *testing.T) {
	t.Parallel()
	probe := [4]byte{1, 0, 0, 0}
	if binary.NativeEndian.Uint32(probe[:]) != 1 {
		t.Skip("host is not little-endian; reference definition does not apply")
	}
	for iter := range 8 {
		var buf [64]byte
		for i := range buf {
			buf[i] = byte(i*13 + iter*7)
		}
		want := buf
		permuteRefLE(&want)
		got := buf
		chachaPermute(&got)
		if got != want {
			t.Fatalf("iter %d: chachaPermute = %x, want %x", iter, got, want)
		}
	}
}

// TestPermuteBuildSelection asserts that the unsafe (endianness-assuming)
// permutation is only selected for little-endian architectures. Big-endian
// targets such as s390x and ppc64 must fall back to the portable,
// explicitly little-endian implementation in permute.go.
func TestPermuteBuildSelection(t *testing.T) {
	t.Parallel()
	cases := []struct {
		goos, goarch string
		wantUnsafe   bool
	}{
		{"linux", "s390x", false},
		{"linux", "ppc64", false},
		{"linux", "mips", false},
		{"linux", "amd64", true},
		{"linux", "386", true},
		{"linux", "arm64", true},
		{"linux", "ppc64le", true},
		{"windows", "amd64", true},
		{"darwin", "arm64", true},
	}
	for _, tc := range cases {
		ctx := build.Default
		ctx.GOOS = tc.goos
		ctx.GOARCH = tc.goarch
		unsafe, err := ctx.MatchFile(".", "permute_unaligned.go")
		if err != nil {
			t.Fatalf("%s/%s: %v", tc.goos, tc.goarch, err)
		}
		portable, err := ctx.MatchFile(".", "permute.go")
		if err != nil {
			t.Fatalf("%s/%s: %v", tc.goos, tc.goarch, err)
		}
		if unsafe != tc.wantUnsafe {
			t.Errorf("%s/%s: permute_unaligned.go selected = %v, want %v", tc.goos, tc.goarch, unsafe, tc.wantUnsafe)
		}
		if portable == unsafe {
			t.Errorf("%s/%s: permute.go and permute_unaligned.go selection is not complementary (portable = %v)", tc.goos, tc.goarch, portable)
		}
	}
}
