//go:build 386 || amd64 || arm64 || ppc64le

package sphincs

import "unsafe"

// chachaPermute applies doRounds directly to the little-endian host words.
func chachaPermute(x *[64]byte) {
	doRounds((*[16]uint32)(unsafe.Pointer(x)))
}
