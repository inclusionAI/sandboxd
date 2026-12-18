// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package runsc

import (
	"encoding/binary"
	"errors"
)

var (
	errLZ4Corrupt  = errors.New("corrupt LZ4 block")
	errLZ4ShortDst = errors.New("LZ4 destination buffer too small")
)

const (
	lz4MinMatch    = 4
	lz4LastLit     = 5
	lz4MFlimit     = 12
	lz4HashLog     = 12
	lz4HashSize    = 1 << lz4HashLog
	lz4HashShift   = 32 - lz4HashLog
	lz4HashMult    = 2654435761
	lz4MaxDistance = 65535
)

// decompressLZ4Block decompresses a standard LZ4 raw block from src into dst.
func decompressLZ4Block(dst, src []byte) (int, error) {
	si := 0
	di := 0
	slen := len(src)
	dlen := len(dst)

	for si < slen {
		token := int(src[si])
		si++

		litLen := token >> 4
		if litLen == 15 {
			for {
				if si >= slen {
					return di, errLZ4Corrupt
				}
				b := int(src[si])
				si++
				litLen += b
				if b != 255 {
					break
				}
				if litLen > dlen-di {
					return di, errLZ4ShortDst
				}
			}
		}
		if si+litLen > slen {
			return di, errLZ4Corrupt
		}
		if di+litLen > dlen {
			return di, errLZ4ShortDst
		}
		copy(dst[di:di+litLen], src[si:si+litLen])
		si += litLen
		di += litLen

		if si == slen {
			break
		}

		if si+2 > slen {
			return di, errLZ4Corrupt
		}
		offset := int(src[si]) | int(src[si+1])<<8
		si += 2
		if offset == 0 || offset > di {
			return di, errLZ4Corrupt
		}

		matchLen := (token & 0x0f) + lz4MinMatch
		if (token & 0x0f) == 15 {
			for {
				if si >= slen {
					return di, errLZ4Corrupt
				}
				b := int(src[si])
				si++
				matchLen += b
				if b != 255 {
					break
				}
				if matchLen > dlen-di {
					return di, errLZ4ShortDst
				}
			}
		}
		if di+matchLen > dlen {
			return di, errLZ4ShortDst
		}

		matchPos := di - offset
		if offset >= matchLen {
			copy(dst[di:di+matchLen], dst[matchPos:matchPos+matchLen])
			di += matchLen
		} else {
			for i := 0; i < matchLen; i++ {
				dst[di] = dst[matchPos+i]
				di++
			}
		}
	}
	return di, nil
}

// compressLZ4Block compresses src into dst using the standard LZ4 block format.
// It returns (0, false) if the block exceeds the uint16 hash table offset
// range or if the output would not fit in dst.
func compressLZ4Block(dst, src []byte) (int, bool) {
	slen := len(src)
	dlen := len(dst)
	if slen == 0 {
		return 0, true
	}

	if slen > lz4MaxDistance {
		return 0, false
	}
	var table [lz4HashSize]uint16
	si := 0
	anchor := 0
	di := 0

	if slen >= lz4MFlimit {
		limit := slen - lz4MFlimit
		matchLimit := slen - lz4LastLit

		h0 := (binary.LittleEndian.Uint32(src[0:4]) * lz4HashMult) >> lz4HashShift
		table[h0] = 0
		si = 1

		for si <= limit {
			v := binary.LittleEndian.Uint32(src[si : si+4])
			h := (v * lz4HashMult) >> lz4HashShift
			ref := int(table[h])
			table[h] = uint16(si)

			if si-ref > lz4MaxDistance || si-ref == 0 || binary.LittleEndian.Uint32(src[ref:ref+4]) != v {
				si++
				continue
			}

			litLen := si - anchor
			matchStart := si
			si += lz4MinMatch
			ref += lz4MinMatch
			for si < matchLimit && src[si] == src[ref] {
				si++
				ref++
			}
			matchLen := (si - matchStart) - lz4MinMatch

			tokPos := di
			if di >= dlen {
				return 0, false
			}
			di++

			var token byte
			if litLen >= 15 {
				token = 15 << 4
				rem := litLen - 15
				for rem >= 255 {
					if di >= dlen {
						return 0, false
					}
					dst[di] = 255
					di++
					rem -= 255
				}
				if di >= dlen {
					return 0, false
				}
				dst[di] = byte(rem)
				di++
			} else {
				token = byte(litLen << 4)
			}

			if di+litLen+2 > dlen {
				return 0, false
			}
			copy(dst[di:di+litLen], src[anchor:anchor+litLen])
			di += litLen

			offset := matchStart - (ref - (si - matchStart))
			dst[di] = byte(offset)
			dst[di+1] = byte(offset >> 8)
			di += 2

			if matchLen >= 15 {
				token |= 15
				rem := matchLen - 15
				for rem >= 255 {
					if di >= dlen {
						return 0, false
					}
					dst[di] = 255
					di++
					rem -= 255
				}
				if di >= dlen {
					return 0, false
				}
				dst[di] = byte(rem)
				di++
			} else {
				token |= byte(matchLen)
			}
			dst[tokPos] = token

			anchor = si
			if si <= limit {
				prevH := (binary.LittleEndian.Uint32(src[si-2:si+2]) * lz4HashMult) >> lz4HashShift
				table[prevH] = uint16(si - 2)
			}
		}
	}

	litLen := slen - anchor
	if di >= dlen {
		return 0, false
	}
	tokPos := di
	di++
	if litLen >= 15 {
		dst[tokPos] = 15 << 4
		rem := litLen - 15
		for rem >= 255 {
			if di >= dlen {
				return 0, false
			}
			dst[di] = 255
			di++
			rem -= 255
		}
		if di >= dlen {
			return 0, false
		}
		dst[di] = byte(rem)
		di++
	} else {
		dst[tokPos] = byte(litLen << 4)
	}
	if di+litLen > dlen {
		return 0, false
	}
	copy(dst[di:di+litLen], src[anchor:slen])
	di += litLen
	return di, true
}
