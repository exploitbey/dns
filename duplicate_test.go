package dns

import "testing"

func TestDuplicateEscapedName(t *testing.T) {
	r1, err := NewRR(`a.example.com. 3600 IN A 192.0.2.1`)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := NewRR(`\097.example.com. 3600 IN A 192.0.2.1`)
	if err != nil {
		t.Fatal(err)
	}
	buf1, buf2 := make([]byte, 512), make([]byte, 512)
	n1, err := PackRR(r1, buf1, 0, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	n2, err := PackRR(r2, buf2, 0, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf1[:n1]) != string(buf2[:n2]) {
		t.Fatalf("precondition failed: wire formats differ")
	}
	if !IsDuplicate(r1, r2) {
		t.Errorf("expected %s/%s to be duplicates, but got false", r1.String(), r2.String())
	}
	if !IsDuplicate(r2, r1) {
		t.Errorf("expected %s/%s to be duplicates, but got false", r2.String(), r1.String())
	}

	r3, err := NewRR(`\065.example.com. 3600 IN A 192.0.2.1`)
	if err != nil {
		t.Fatal(err)
	}
	if !IsDuplicate(r1, r3) {
		t.Errorf("expected %s/%s to be duplicates, but got false", r1.String(), r3.String())
	}

	r4, err := NewRR(`\098.example.com. 3600 IN A 192.0.2.1`)
	if err != nil {
		t.Fatal(err)
	}
	if IsDuplicate(r1, r4) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", r1.String(), r4.String())
	}

	m1, err := NewRR(`example.com. 3600 IN MX 10 a.example.com.`)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := NewRR(`example.com. 3600 IN MX 10 a\.b.example.com.`)
	if err != nil {
		t.Fatal(err)
	}
	m3, err := NewRR(`example.com. 3600 IN MX 10 a\046b.example.com.`)
	if err != nil {
		t.Fatal(err)
	}
	if IsDuplicate(m1, m2) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", m1.String(), m2.String())
	}
	if !IsDuplicate(m2, m3) {
		t.Errorf("expected %s/%s to be duplicates, but got false", m2.String(), m3.String())
	}
}

func TestDuplicateA(t *testing.T) {
	a1, _ := NewRR("www.example.org. 2700 IN A 127.0.0.1")
	a2, _ := NewRR("www.example.org. IN A 127.0.0.1")
	if !IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s to be duplicates, but got false", a1.String(), a2.String())
	}

	a2, _ = NewRR("www.example.org. IN A 127.0.0.2")
	if IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", a1.String(), a2.String())
	}
}

func TestDuplicateTXT(t *testing.T) {
	a1, _ := NewRR("www.example.org. IN TXT \"aa\"")
	a2, _ := NewRR("www.example.org. IN TXT \"aa\"")

	if !IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s to be duplicates, but got false", a1.String(), a2.String())
	}

	a2, _ = NewRR("www.example.org. IN TXT \"aa\" \"bb\"")
	if IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", a1.String(), a2.String())
	}

	a1, _ = NewRR("www.example.org. IN TXT \"aa\" \"bc\"")
	if IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", a1.String(), a2.String())
	}
}

func TestDuplicateSVCB(t *testing.T) {
	a1, _ := NewRR(`example.com. 3600 IN SVCB 1 . ipv6hint=1::3:3:3:3 key65300=\254\032\030\000\ \043,\;`)
	a2, _ := NewRR(`example.com. 3600 IN SVCB 1 . ipv6hint=1:0::3:3:3:3 key65300="\254\ \030\000 +\,;"`)

	if !IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s to be duplicates, but got false", a1.String(), a2.String())
	}

	a2, _ = NewRR(`example.com. 3600 IN SVCB 1 . ipv6hint=1::3:3:3:3 key65300="\255\ \030\000 +\,;"`)

	if IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", a1.String(), a2.String())
	}

	a1, _ = NewRR(`example.com. 3600 IN SVCB 1 . ipv6hint=1::3:3:3:3`)

	if IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", a1.String(), a2.String())
	}

	a2, _ = NewRR(`example.com. 3600 IN SVCB 1 . ipv4hint=1.1.1.1`)

	if IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", a1.String(), a2.String())
	}

	a1, _ = NewRR(`example.com. 3600 IN SVCB 1 . ipv4hint=1.1.1.1,1.0.2.1`)

	if IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", a1.String(), a2.String())
	}
}

func TestDuplicateOwner(t *testing.T) {
	a1, _ := NewRR("www.example.org. IN A 127.0.0.1")
	a2, _ := NewRR("www.example.org. IN A 127.0.0.1")
	if !IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s to be duplicates, but got false", a1.String(), a2.String())
	}

	a2, _ = NewRR("WWw.exaMPle.org. IN A 127.0.0.2")
	if IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s to be duplicates, but got false", a1.String(), a2.String())
	}
}

func TestDuplicateDomain(t *testing.T) {
	a1, _ := NewRR("www.example.org. IN CNAME example.org.")
	a2, _ := NewRR("www.example.org. IN CNAME example.org.")
	if !IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s to be duplicates, but got false", a1.String(), a2.String())
	}

	a2, _ = NewRR("www.example.org. IN CNAME exAMPLe.oRG.")
	if !IsDuplicate(a1, a2) {
		t.Errorf("expected %s/%s to be duplicates, but got false", a1.String(), a2.String())
	}
}

func TestDuplicateWrongRrtype(t *testing.T) {
	// Test that IsDuplicate won't panic for a record that's lying about
	// it's Rrtype.

	r1 := &A{Hdr: RR_Header{Rrtype: TypeA}}
	r2 := &AAAA{Hdr: RR_Header{Rrtype: TypeA}}
	if IsDuplicate(r1, r2) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", r1.String(), r2.String())
	}

	r3 := &AAAA{Hdr: RR_Header{Rrtype: TypeA}}
	r4 := &A{Hdr: RR_Header{Rrtype: TypeA}}
	if IsDuplicate(r3, r4) {
		t.Errorf("expected %s/%s not to be duplicates, but got true", r3.String(), r4.String())
	}

	r5 := &AAAA{Hdr: RR_Header{Rrtype: TypeA}}
	r6 := &AAAA{Hdr: RR_Header{Rrtype: TypeA}}
	if !IsDuplicate(r5, r6) {
		t.Errorf("expected %s/%s to be duplicates, but got false", r5.String(), r6.String())
	}
}
