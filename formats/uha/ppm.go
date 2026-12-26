package uha

import "errors"

func uhaPPMDecode(src []byte, order int, usize uint32, memberEnds []uint32, out []byte) error {
	return errors.New("uha: UHARC PPM (-mx) compression is not supported")
}
