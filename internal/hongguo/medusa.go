// SPDX-License-Identifier: GPL-3.0-only
// x-medusa — the primary playback signature (spec §4). One encrypted
// envelope binding query, body, device, and timestamp, in three shapes
// that share the same assembly:
//
//   - legacy (buildMedusa): hardcoded constants, non-playback app APIs
//     and the legacy playback path; head byte 0x35, prefix word 3,
//     literal AES key/IV, carrier v5=false.
//   - mobile V5 (buildMobileMedusa): profile-driven constants, the
//     player/v1 and video_tab playback paths; head byte 0xca, prefix
//     word 5, MD5-derived key/IV, carrier v5=true.
//   - full-mobile V5 (buildFullMobileMedusa): the real-device V5 shape
//     used by the full-mobile player/v1 and single-video paths; same
//     envelope as mobile V5, different env/counters/field-21.
//
// The assembly (spec §4.1 steps 4-10) is shared: SM3-derived XOR hash
// and seed, xmxor + reverse + seed-XOR transform, check word, pack,
// AES-V3 carrier, ts-XORed prefix, base64. What differs per shape is
// only the message fields and the key/IV source. The primitives it
// assembles (SM3, F13, AES-V3 carrier, xmxor, Helios/Gorgon for the
// sibling headers) are already rewritten from the spec; this file is
// the assembly of those pieces plus the field layout.
//
// Clean-device values (spec §7, v1.0.8 fix): flags all zero, field-21
// 369 everywhere. Do not reintroduce the old flag bytes or field-21 312.
package hongguo

import (
	"crypto/md5"
	"encoding/base64"
	"net/url"
	"os"
	"strings"
	"time"
)

// Legacy Medusa constants (spec §4.2). Hardcoded in code — no profile
// override exists for the legacy path, so a rotation here needs a
// rebuild (see §4.2 "what breaks").
var (
	legacyMedusaSignKey = unhex("8ebdfa3806ecc5cee79423e6029ed82540bc2218bb7eaef71cb691f7aa8aa2f5")
	legacyMedusaAESKey  = unhex("f1593376766ea98d34f31b057a9d5be4")
	legacyMedusaAESIV   = unhex("1fe109a4125283f418de9e051a969e12")
	legacyMedusaMagic   = unhex("f7e85ffad7d7dc3bd62ac87057cf6118")
)

const (
	legacyMedusaLicense    = "1588093228"
	legacyMedusaSDKVersion = "v04.06.04-ml-android"
	legacyMedusaSDKCode    = 67503104
	legacyMedusaEnvVersion = "v04.06.04.03-bugfix"
	legacyMedusaField21    = 369
	legacyMedusaHead       = 0x35
	legacyMedusaPrefixWord = 3
	legacyMedusaStateJSON  = `{"cmr":16777216,"cmr2":16777216,"un_h":1879194040,"vpn":0,"kd":0,"fkd":3672518972,"pd":-1872573247,"dyn":"","do":0,"tk":true}`
)

const (
	// v5MedusaHead is the packed head byte of the V5 envelope (spec §4.1
	// step 7); v5MedusaPrefixWord is the 4-byte version word XORed into
	// the prefix (step 9).
	v5MedusaHead       = 0xca
	v5MedusaPrefixWord = 5
)

// medusaFlags returns a fresh 8-byte all-zero flags block (spec §7).
func medusaFlags() []byte { return make([]byte, 8) }

// medusaHashSeed derives the repeating XOR hash and the 4-byte seed from
// the sign key and the per-request random (spec §4.1 step 4). The seed
// comes from the random alone, not from the digest: high = (random>>16)
// & 0xff; seed = le32(^((high<<11 | random>>24) ^ (high>>5) ^ high)).
// There is no keyHash seed — an earlier handbook draft's claim that
// seed = digest[32:36] was wrong.
func medusaHashSeed(signKey []byte, random uint32) (hash, seed []byte) {
	hash = sm3(join(signKey, le32(random), signKey))
	high := random >> 16 & 255
	seed = le32(^((high<<11 | random>>24) ^ (high >> 5) ^ high))
	return hash, seed
}

// medusaTransform XORs the message with the hash (repeating), reverses
// the whole buffer, then XORs each byte i with seed[(^i)&3]
// (spec §4.1 step 5). The flags block is prepended before the transform.
func medusaTransform(flags, message, hash, seed []byte) []byte {
	transformed := join(flags, xmxor(message, hash))
	for i, j := 0, len(transformed)-1; i < j; i, j = i+1, j-1 {
		transformed[i], transformed[j] = transformed[j], transformed[i]
	}
	for i := range transformed {
		transformed[i] ^= seed[(^i)&3]
	}
	return transformed
}

// medusaCheck builds the check word (spec §4.1 step 6):
// 0x18000001 | (queryHash[0]&63)<<14 | (digest[0]&63)<<8.
func medusaCheck(qh0, digest0 byte) uint32 {
	return uint32(0x18000001) | uint32(qh0&63)<<14 | uint32(digest0&63)<<8
}

// medusaPrefix builds the 20-byte prefix: le32(versionWord) || magic,
// each byte XORed with the ts byte at the same position mod 4
// (spec §4.1 step 9). The legacy form XORs each 4-byte word with ts as
// a uint32, which is the same operation on little-endian bytes.
func medusaPrefix(versionWord uint32, magic []byte, ts uint32) []byte {
	prefix := join(le32(versionWord), magic)
	stamp := le32(ts)
	for i := range prefix {
		prefix[i] ^= stamp[i&3]
	}
	return prefix
}

// medusaSeal assembles a Medusa envelope from a built message
// (spec §4.1 steps 4-10): hash/seed, transform, check word, pack,
// AES-V3 carrier encrypt, ts-XORed prefix, base64. key/iv are the
// carrier key/IV (literal for legacy, MD5-derived for V5); v5 selects
// the V5 carrier table set. random is the per-request random;
// packedRandom is the second random drawn for the packed head.
func medusaSeal(head byte, versionWord uint32, magic, signKey []byte, ts, random, packedRandom uint32, message, qh, digest []byte, key, iv []byte, v5 bool) string {
	hash, seed := medusaHashSeed(signKey, random)
	transformed := medusaTransform(medusaFlags(), message, hash, seed)
	check := medusaCheck(qh[0], digest[0])
	packed := join([]byte{head}, le32(packedRandom), le32(check), transformed, []byte{byte(random >> 16), byte(random >> 24)})
	encrypted := newSigningCarrier(key, ts, v5).encrypt(packed, iv)
	prefix := medusaPrefix(versionWord, magic, ts)
	return base64.StdEncoding.EncodeToString(join(prefix, []byte{byte(random), byte(random >> 8), 0, 1}, encrypted))
}

// legacyDeviceProto is the 38-field deviceInfo block of the legacy env
// (spec §4.2; the V5 mobile path builds its own inline, and the
// full-mobile path uses fullMobileDeviceProof).
func legacyDeviceProto(id, nonce string, started int64) []byte {
	return proto(sf(1, 1), sf(2, 2), sf(3, "8662"), sf(4, id), sf(5, nonce), sf(6, "!noperm!"), sf(7, -888888), sf(8, -888888), sf(9, 3), sf(10, -888888), sf(11, "!notset!"), sf(12, "Asia/Shanghai,8"), sf(13, "zh_CN"), sf(14, 4), sf(16, float32(0)), sf(17, float32(0)), sf(18, float32(0)), sf(19, float32(0)), sf(20, float32(0)), sf(21, float32(0)), sf(22, "16"), sf(23, 41), sf(24, 36), sf(25, started), sf(26, started), sf(27, started), sf(28, started), sf(29, -1), sf(30, "25053RT47C"), sf(31, "Redmi"), sf(32, "25053RT47C"), sf(33, "25053RT47C"), sf(34, "Xiaomi"), sf(35, "Redmi"), sf(36, "Redmi"), sf(38, 31))
}

// legacyMedusaMessage builds the legacy protobuf message (spec §4.2).
// Field 2 is 3 (not 5); field 15 counters are (1:111, 2:10, 3:694367,
// 5:586952199); field 16 is the raw nonce; field 19 is
// SM3(query || bodyMD5 || "none"); field 21 is 369. Random draws, in
// order: messageRand, envLaunch, envPID.
func legacyMedusaMessage(query string, bh [16]byte, qh, f13 []byte, ts uint32, dev *device, nonce string, started int64, nextRandom func() uint32, versionName string) []byte {
	nested := proto(sf(1, 111), sf(2, 10), sf(3, 694367), sf(5, 586952199))
	messageRand := nextRandom()
	envLaunch := int(uint64(nextRandom())*21>>32) + 100
	envPID := int(uint64(nextRandom())*2000>>32) + 10001
	env := proto(sf(1, envLaunch), sf(2, 146331399), sf(3, 146331396), sf(5, 7), sf(6, legacyMedusaEnvVersion), sf(7, envPID), sf(12, legacyDeviceProto(dev.DeviceID, nonce, started)), sf(13, proto(sf(1, ts), sf(2, -2), sf(4, 200))), sf(14, versionName))
	queryHash := sm3(join([]byte(query), bh[:], []byte("none")))
	flags := medusaFlags()
	return proto(sf(1, legacyMedusaMagic), sf(2, 3), sf(3, messageRand), sf(4, "8662"), sf(5, dev.DeviceID), sf(6, legacyMedusaLicense), sf(7, versionName), sf(8, legacyMedusaSDKVersion), sf(9, legacyMedusaSDKCode), sf(10, flags), sf(12, ts), sf(13, f13), sf(14, qh[:6]), sf(15, nested), sf(16, nonce), sf(17, ts), sf(19, queryHash), sf(20, "none"), sf(21, legacyMedusaField21), sf(23, env), sf(24, legacyMedusaStateJSON))
}

// buildMedusa is the legacy Medusa envelope (spec §4.2) for non-playback
// app APIs and the legacy playback path.
func buildMedusa(query string, body []byte, ts uint32, dev *device, nonce string, started int64, nextRandom func() uint32, versionName string) string {
	bh := signingBodyHash(body)
	qh := sm3([]byte(query))
	f13 := hashF13(qh, bh[:], ts)
	message := legacyMedusaMessage(query, bh, qh, f13, ts, dev, nonce, started, nextRandom, versionName)
	random := nextRandom()
	packedRandom := nextRandom()
	return medusaSeal(legacyMedusaHead, legacyMedusaPrefixWord, legacyMedusaMagic, legacyMedusaSignKey, ts, random, packedRandom, message, qh, f13, legacyMedusaAESKey, legacyMedusaAESIV, false)
}

// v5DeviceToken normalises the process nonce to the 25-char device
// token: "A" + 24 chars.
func v5DeviceToken(nonce string) string {
	if len(nonce) == 25 && strings.HasPrefix(nonce, "A") {
		return nonce
	}
	return "A" + (nonce + "AAAAAAAAAAAAAAAAAAAAAAAA")[:24]
}

// mobileMedusaMessage builds the mobile V5 protobuf message
// (spec §4.1). Field 2 is 5; field 15 counters are (1:305, 2:4,
// 3:694367, 5:1621072674); field 16 is the device token; field 20 is
// "none"; field 21 comes from the profile; field 24 is the mobile
// state JSON. The env carries the inline deviceInfo block. Random
// draws, in order: envLaunch, envPID, message field 3.
func mobileMedusaMessage(pb PlaybackProfile, m5 MedusaV5Profile, magic []byte, query string, bh [16]byte, qh, f13 []byte, ts uint32, dev *device, nonce string, started int64, nextRandom func() uint32) []byte {
	deviceToken := v5DeviceToken(nonce)
	if dev.sdiToken != "" {
		deviceToken = dev.sdiToken
	}
	brand := "HONOR"
	if pb.MobileChannel == "update_64" || pb.MobileDeviceType == pb.Register.DeviceModel {
		brand = firstNonEmpty(pb.Register.DeviceBrand, "Redmi")
	}
	envLaunch := int(uint64(nextRandom())*21>>32) + 100
	envPID := int(uint64(nextRandom())*2000>>32) + 10001
	deviceInfo := proto(
		sf(1, 1), sf(2, 2), sf(3, "8662"), sf(4, dev.DeviceID),
		sf(5, deviceToken), sf(6, "!noperm!"),
		sf(7, -888888), sf(8, -888888), sf(9, 3), sf(10, -888888),
		sf(11, "!notset!"), sf(12, "Asia/Shanghai,8"), sf(13, "zh_CN"), sf(14, 4),
		sf(16, float32(0)), sf(17, float32(0)), sf(18, float32(0)),
		sf(19, float32(0)), sf(20, float32(0)), sf(21, float32(0)),
		sf(22, pb.MobileOSVersion), sf(23, 41), sf(24, 36),
		sf(25, started), sf(26, started), sf(27, started), sf(28, int64(ts)*1000),
		sf(29, -1), sf(30, pb.MobileDeviceType), sf(31, brand),
		sf(32, pb.MobileDeviceType), sf(33, pb.MobileDeviceType),
		sf(34, brand), sf(35, brand), sf(36, brand), sf(38, 31),
	)
	env := proto(
		sf(1, envLaunch), sf(2, 247235599), sf(3, 247235596),
		sf(5, 7), sf(6, m5.EnvVersion), sf(7, envPID),
		sf(8, pb.MobileChannel), sf(12, deviceInfo),
		sf(13, proto(sf(1, ts), sf(2, -2), sf(4, 200))),
		sf(14, pb.MobileVersionName),
	)
	flags := medusaFlags()
	return proto(sf(1, magic), sf(2, 5), sf(3, nextRandom()), sf(4, "8662"),
		sf(5, dev.DeviceID), sf(6, m5.License), sf(7, pb.MobileVersionName), sf(8, m5.SDKVersion),
		sf(9, m5.SDKCode), sf(10, flags), sf(12, ts), sf(13, f13), sf(14, qh[:6]),
		sf(15, proto(sf(1, 305), sf(2, 4), sf(3, 694367), sf(5, 1621072674))),
		sf(16, deviceToken),
		sf(17, ts), sf(20, "none"), sf(21, m5.MobileField21State), sf(23, env),
		sf(24, m5.MobileStateJSON))
}

// buildMobileMedusa is the mobile V5 Medusa envelope (spec §4.1) for
// the player/v1 and video_tab playback paths.
func buildMobileMedusa(query string, body []byte, ts uint32, dev *device, nonce string, started int64, nextRandom func() uint32) string {
	prof := activeProfile()
	pb := prof.raw.Playback
	m5 := pb.MedusaV5
	bh := signingBodyHash(body)
	qh := sm3([]byte(query))
	f13 := hashF13Profile(qh, bh[:], ts, true)
	message := mobileMedusaMessage(pb, m5, prof.magic, query, bh, qh, f13, ts, dev, nonce, started, nextRandom)
	random := nextRandom()
	packedRandom := nextRandom()
	key, iv := md5.Sum(prof.signKey[:16]), md5.Sum(prof.signKey[16:])
	return medusaSeal(v5MedusaHead, v5MedusaPrefixWord, prof.magic, prof.signKey, ts, random, packedRandom, message, qh, f13, key[:], iv[:], true)
}

// fullMobileMedusaEnv builds the real-device env block shared by the
// full-mobile playback paths (spec §4.1): field 1 is 1, PID is the
// process PID, field 15 is 2114, field 19 is now in ms, field 12 is
// the real-device proof.
func fullMobileMedusaEnv(m5 MedusaV5Profile, channel, versionName string, dev *device, now time.Time) []byte {
	return proto(sf(1, 1), sf(6, m5.EnvVersion), sf(7, os.Getpid()), sf(8, channel),
		sf(12, fullMobileDeviceProof(dev)), sf(14, versionName), sf(15, 2114), sf(19, now.UnixMilli()))
}

// fullMobileMedusaMessage builds the full-mobile V5 protobuf message
// (spec §4.1): counters (1:1, 2:694367, 3:694367, 5:694367), no field
// 16, field 21 and state JSON are the full-mobile profile values.
func fullMobileMedusaMessage(prof *resolvedProfile, m5 MedusaV5Profile, q url.Values, qh, proof []byte, ts uint32, dev *device, now time.Time) []byte {
	env := fullMobileMedusaEnv(m5, q.Get("channel"), q.Get("version_name"), dev, now)
	flags := medusaFlags()
	return proto(sf(1, prof.magic), sf(2, 5), sf(3, random32()), sf(4, "8662"), sf(5, dev.DeviceID), sf(6, m5.License),
		sf(7, q.Get("version_name")), sf(8, m5.SDKVersion), sf(9, m5.SDKCode), sf(10, flags), sf(12, ts), sf(13, proof), sf(14, qh[:6]),
		sf(15, proto(sf(1, 1), sf(2, 694367), sf(3, 694367), sf(5, 694367))), sf(17, ts), sf(20, "none"), sf(21, m5.FullField21Status), sf(23, env), sf(24, m5.FullStateJSON))
}

// buildFullMobileMedusa is the real-device V5 Medusa envelope shared by
// the full-mobile player/v1 and single-video paths (spec §4.1). q
// carries the full-mobile query params (channel/version_name); qh and
// proof are the query hash and field-13 digest for the final query.
func buildFullMobileMedusa(q url.Values, ts uint32, dev *device, now time.Time, qh, proof []byte) string {
	prof := activeProfile()
	m5 := prof.raw.Playback.MedusaV5
	message := fullMobileMedusaMessage(prof, m5, q, qh, proof, ts, dev, now)
	random := random32()
	packedRandom := random32()
	key, iv := md5.Sum(prof.signKey[:16]), md5.Sum(prof.signKey[16:])
	return medusaSeal(v5MedusaHead, v5MedusaPrefixWord, prof.magic, prof.signKey, ts, random, packedRandom, message, qh, proof, key[:], iv[:], true)
}
