package hongguo

import (
	"bytes"
	"strings"
	"testing"
)

func TestSDICodecRoundTrip(t *testing.T) {
	for _, plain := range [][]byte{
		[]byte("hello"),
		proto(sf(1, "token-value"), sf(2, 200)),
		bytes.Repeat([]byte("abcd"), 500),
	} {
		for _, nonce := range [][4]byte{{0, 0, 0, 0}, {1, 2, 3, 4}, {0xff, 0xee, 0xdd, 0xcc}} {
			packet, err := sdiEncodeRequest(plain, 1765450000000, nonce, 0xa5)
			if err != nil {
				t.Fatal(err)
			}
			fields, err := readProtoFields(packet)
			if err != nil {
				t.Fatal(err)
			}
			var ciphertext []byte
			for _, f := range fields {
				if f.tag == 4 {
					ciphertext = f.bytes
				}
				if f.tag == 1 && f.varint != sdiRequestMagic {
					t.Fatalf("magic = %x", f.varint)
				}
				if f.tag == 5 && f.varint != 1765450000000*2 {
					t.Fatalf("millis field = %d", f.varint)
				}
			}
			got, err := sdiDecrypt(ciphertext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatalf("round trip mismatch: %q vs %q", got, plain)
			}
		}
	}
}

func TestSDIDecodeResponse(t *testing.T) {
	// Build a response packet with our own codec: inner {1: token,
	// 2: status} encrypted like a request container.
	inner := proto(sf(1, "A123456789012345678901234"), sf(2, 202))
	nonce := [4]byte{9, 8, 7, 6}
	var comp bytes.Buffer
	// Reuse the request encoder's container by encrypting directly.
	_ = comp
	packet, err := sdiEncodeRequest(inner, 1765450000000, nonce, 0x40)
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := readProtoFields(packet)
	var ciphertext []byte
	for _, f := range fields {
		if f.tag == 4 {
			ciphertext = f.bytes
		}
	}
	var resp []byte
	resp = appendProtoNumber(resp, 1, sdiRespMagic)
	resp = appendProtoNumber(resp, 2, 2)
	resp = appendProtoBytes(resp, 6, ciphertext)
	tok, err := sdiDecodeResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Value != "A123456789012345678901234" || tok.Status != 202 {
		t.Fatalf("token = %+v", tok)
	}
	if _, err := sdiDecodeResponse([]byte{0x08, 0x01}); err == nil {
		t.Fatal("bad envelope accepted")
	}
}

func TestSDIPayloadShape(t *testing.T) {
	dev := &device{DeviceID: "123456789", IID: "987654321", CDID: randomUUID()}
	payload := sdiPayload(dev, "")
	fields, err := readProtoFields(payload)
	if err != nil {
		t.Fatal(err)
	}
	tags := map[int]bool{}
	for _, f := range fields {
		tags[f.tag] = true
	}
	for _, want := range []int{1, 3, 4, 5, 6, 7, 8, 11, 16, 17} {
		if !tags[want] {
			t.Errorf("payload missing field %d", want)
		}
	}
	if tags[2] {
		t.Error("field 2 present without previous token")
	}
	withToken := sdiPayload(dev, "prev-token")
	if !strings.Contains(string(withToken), "prev-token") {
		t.Error("previous token not in payload")
	}
}
