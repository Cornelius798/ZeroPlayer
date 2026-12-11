package hongguo

import "testing"

func TestParseRegistrationIdentity(t *testing.T) {
	d, err := parseRegistrationIdentity([]byte(`{"device_id_str":"1234567890123","install_id_str":"9876543210987","code":0}`), "cdid-x")
	if err != nil || d.DeviceID != "1234567890123" || d.IID != "9876543210987" || d.CDID != "cdid-x" {
		t.Fatalf("str form: %+v %v", d, err)
	}
	d, err = parseRegistrationIdentity([]byte(`{"device_id":1234567890123,"iid":9876543210987}`), "cdid-y")
	if err != nil || d.DeviceID != "1234567890123" || d.IID != "9876543210987" {
		t.Fatalf("number form: %+v %v", d, err)
	}
	for _, body := range []string{
		`{"device_id_str":"0","install_id_str":"0"}`,
		`{"code":0}`,
		`not json`,
	} {
		if _, err := parseRegistrationIdentity([]byte(body), "c"); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestSearchCursorStore(t *testing.T) {
	storeSearchCursor("kw-test", 2, searchCursor{nextOffset: 6, searchID: "sid", passback: "5"})
	c, ok := loadSearchCursor("kw-test", 2)
	if !ok || c.nextOffset != 6 || c.searchID != "sid" || c.passback != "5" {
		t.Fatalf("cursor = %+v ok=%v", c, ok)
	}
	if _, ok := loadSearchCursor("kw-test", 3); ok {
		t.Fatal("phantom cursor")
	}
}
