// SPDX-License-Identifier: AGPL-3.0-or-later

package geo

import (
	"errors"
	"fmt"
)

// The files are protocol buffers. What is needed of the format is little:
// varints and length-delimited fields, read here without a library.

var errTruncated = errors.New("geo: the file ends inside a field")

// wire types
const (
	wireVarint = 0
	wireI64    = 1
	wireBytes  = 2
	wireI32    = 5
)

// fields walks the fields of one message: for each, its number, its wire
// type, and its value (the varint, or the bytes).
func fields(b []byte, each func(num int, typ int, v uint64, data []byte) error) error {
	for len(b) > 0 {
		key, n := uvarint(b)
		if n <= 0 {
			return errTruncated
		}
		b = b[n:]
		num, typ := int(key>>3), int(key&7)
		var v uint64
		var data []byte
		switch typ {
		case wireVarint:
			v, n = uvarint(b)
			if n <= 0 {
				return errTruncated
			}
			b = b[n:]
		case wireI64:
			if len(b) < 8 {
				return errTruncated
			}
			b = b[8:]
		case wireI32:
			if len(b) < 4 {
				return errTruncated
			}
			b = b[4:]
		case wireBytes:
			l, n := uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return errTruncated
			}
			data = b[n : n+int(l)]
			b = b[n+int(l):]
		default:
			return fmt.Errorf("geo: wire type %d is not one these files use", typ)
		}
		if err := each(num, typ, v, data); err != nil {
			return err
		}
	}
	return nil
}

func uvarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

// appendField appends a length-delimited field.
func appendField(dst []byte, num int, data []byte) []byte {
	dst = appendUvarint(dst, uint64(num)<<3|wireBytes)
	dst = appendUvarint(dst, uint64(len(data)))
	return append(dst, data...)
}

// appendVarintField appends a varint field.
func appendVarintField(dst []byte, num int, v uint64) []byte {
	dst = appendUvarint(dst, uint64(num)<<3|wireVarint)
	return appendUvarint(dst, v)
}

func appendUvarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}
