// SPDX-License-Identifier: GPL-3.0-only
// Helios and Ladon are the two timestamp ciphers of the Hongguo signing
// protocol (spec §3). Both are the same 34-round ARX block construction
// over a 34-word schedule, differing only in message and in how the
// schedule's second rotation is spelled. This file is our own
// implementation, written from the spec: the schedule is built once here
// and shared by all three call sites (playback Helios, playback Ladon,
// danmaku Ladon), which the old code had duplicated in three different
// queue spellings. Protocol constants are ByteDance wire facts; the
// implementation is ours.
//
// Schedule (spec §3.1 step 2 / §3.2): the 32-byte key is the ASCII hex of
// MD5(salt || aid-or-seed). schedule[0] is its first word; the next three
// words form a pending queue that grows by one word per step:
//
//	next = (rotr8(pending[i]) + schedule[i]) ^ i
//	schedule[i+1] = next ^ rotl(schedule[i], secondRot)
//
// The three old spellings of this recurrence (Helios's two-word queue,
// Ladon's pending slice, danmaku's left/right queue) were verified to
// produce byte-identical schedules before this file was written.
//
// Rotation spelling (kept distinct on purpose): Helios writes the second
// rotation as RotateLeft64(x, -61) and Ladon as RotateLeft64(x, 3). Both
// denote the same rotation (-61 ≡ 3 mod 64), but the call sites keep
// their own spelling so neither is silently rewritten to match the other.
package hongguo

import (
	"encoding/binary"
	"math/bits"
)

// arxScheduleRounds is the number of ARX rounds in both timestamp ciphers.
const arxScheduleRounds = 34

// arxSchedule builds the 35-word schedule (schedule[0] plus 34 derived
// words) from the 32-byte ASCII hex key. Callers use schedule[:34] as
// the round keys. secondRot is the rotation folded into the next schedule
// word: -61 at the Helios call site, 3 at the Ladon call sites.
func arxSchedule(key []byte, secondRot int) [35]uint64 {
	var schedule [35]uint64
	schedule[0] = binary.LittleEndian.Uint64(key[0:8])
	pending := []uint64{
		binary.LittleEndian.Uint64(key[8:16]),
		binary.LittleEndian.Uint64(key[16:24]),
		binary.LittleEndian.Uint64(key[24:32]),
	}
	for i := 0; i < arxScheduleRounds; i++ {
		next := (bits.RotateLeft64(pending[i], -8) + schedule[i]) ^ uint64(i)
		pending = append(pending, next)
		schedule[i+1] = next ^ bits.RotateLeft64(schedule[i], secondRot)
	}
	return schedule
}
