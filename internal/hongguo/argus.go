// SPDX-License-Identifier: GPL-3.0-only
// Argus 551 and Ladon wire protocol ported from ch6vip/fqapp's GPL-3.0
// rust/src/sign/{argus,ladon,simon}.rs at 26372004f052fb81d6ce61a09de89fc7555b1d46.
// Cross-checked with the independent fixed vectors from
// zfdang/hongguo-open-player PR #92 (src/server/native/argus.js, GPL-3.0-only).
//
// The Argus 551 envelope itself lives in argus551.go (rewritten from
// spec §5 in Phase 2 module 5); this file keeps the shared licence id
// and the Ladon timestamp cipher (spec §3.2, rewritten in module 2).
package hongguo

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"strconv"
)

const playbackLicenseID = "1611921764"

func playbackLadon(ts uint32, aid string, nonce uint32) string {
	salt := le32(nonce)
	digest := md5.Sum(join(salt, []byte(aid)))
	key := []byte(hex.EncodeToString(digest[:]))
	schedule := arxSchedule(key, 3)
	message := pkcs7([]byte(strconv.FormatUint(uint64(ts), 10) + "-" + playbackLicenseID + "-" + aid))
	for offset := 0; offset < len(message); offset += 16 {
		a := binary.LittleEndian.Uint64(message[offset:])
		b := binary.LittleEndian.Uint64(message[offset+8:])
		for _, k := range schedule[:34] {
			b = (a + bits.RotateLeft64(b, -8)) ^ k
			a = bits.RotateLeft64(a, 3) ^ b
		}
		binary.LittleEndian.PutUint64(message[offset:], a)
		binary.LittleEndian.PutUint64(message[offset+8:], b)
	}
	return base64.StdEncoding.EncodeToString(join(salt, message))
}
