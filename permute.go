//go:build !386 && !amd64 && !arm64 && !ppc64le

package sphincs

import "encoding/binary"

// chachaPermute applies doRounds to 16 little-endian words in buf.
func chachaPermute(buf *[64]byte) {
	var x [16]uint32
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(buf[4*i:])
	}
	doRounds(&x)
	for i := range x {
		binary.LittleEndian.PutUint32(buf[4*i:], x[i])
	}
}
