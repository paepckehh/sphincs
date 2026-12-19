package sphincs

import (
	"math/bits"
	"testing"
)

func doRoundsRef(x *[16]uint32) {
	qr := func(a, b, c, d *uint32) {
		*a += *b
		*d = bits.RotateLeft32(*d^*a, 16)
		*c += *d
		*b = bits.RotateLeft32(*b^*c, 12)
		*a += *b
		*d = bits.RotateLeft32(*d^*a, 8)
		*c += *d
		*b = bits.RotateLeft32(*b^*c, 7)
	}
	for range chachaRounds / 2 {
		qr(&x[0], &x[4], &x[8], &x[12])
		qr(&x[1], &x[5], &x[9], &x[13])
		qr(&x[2], &x[6], &x[10], &x[14])
		qr(&x[3], &x[7], &x[11], &x[15])
		qr(&x[0], &x[5], &x[10], &x[15])
		qr(&x[1], &x[6], &x[11], &x[12])
		qr(&x[2], &x[7], &x[8], &x[13])
		qr(&x[3], &x[4], &x[9], &x[14])
	}
}

func TestDoRoundsMatchesReference(t *testing.T) {
	t.Parallel()
	for iter := range 8 {
		var in [16]uint32
		for i := range in {
			in[i] = uint32(iter*len(in)+i)*0x9e3779b9 ^ uint32(iter)<<16
		}
		want := in
		doRoundsRef(&want)
		got := in
		doRounds(&got)
		if got != want {
			t.Fatalf("iter %d: doRounds = %x, want %x", iter, got, want)
		}
	}
}

func TestChachaPrgRejectsShortKey(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatal("chachaPrg accepted a short key")
		}
	}()
	chachaPrg(make([]byte, 64), make([]byte, 31))
}
