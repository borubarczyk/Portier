package server

import "testing"

func TestAppWebRequests(t *testing.T) {
	st := testStore(t)
	line := `zabbix:8080 192.168.1.52 - - [27/Dec/2026:08:17:00 +0100] "GET /zabbix.php HTTP/1.1" 200 67115 "-" "Mozilla/5.0"`
	send := func(image string) sourceView {
		t.Helper()
		if err := st.Ingest(&Payload{Agent: "srv", Batches: []Batch{{Source: "container", Name: "Kontener " + image, Image: image, Lines: []Line{{S: line}}}}}); err != nil {
			t.Fatal(err)
		}
		l, _ := st.sourceViews()
		for _, v := range l {
			if v.Name == "Kontener "+image {
				return v
			}
		}
		t.Fatal(l)
		return sourceView{}
	}
	if v := send("zabbix-web-apache"); v.Events != 1 { // sam jest serwerem WWW
		t.Fatalf("%+v", v)
	}
	if v := send("zabbix"); v.Events != 0 || v.State != "dup" {
		t.Fatalf("%+v", v)
	}
	if err := st.setWeb("srv", "Kontener zabbix", true); err != nil {
		t.Fatal(err)
	}
	if v := send("zabbix"); v.Events != 1 || !v.Web {
		t.Fatalf("%+v", v)
	}
	st2 := testStore(t)
	if err := st2.Ingest(&Payload{Agent: "srv", Batches: []Batch{{Source: "container", Name: "Kontener app", Image: "app", Lines: []Line{{S: line}, {S: `192.168.1.5 dziwny układ "GET /x HTTP/1.1"`}}}}}); err != nil {
		t.Fatal(err)
	}
	if l, _ := st2.sourceViews(); l[0].State != "dup" || l[0].Dup != 1 || l[0].Skip {
		t.Fatalf("%+v", l[0])
	}
	st3 := testStore(t)
	if err := st3.Ingest(&Payload{Agent: "srv", Batches: []Batch{{Source: "container", Name: "Kontener app", Image: "app", Lines: []Line{{S: `192.168.1.5 dziwny układ "GET /x HTTP/1.1"`}}}}}); err != nil {
		t.Fatal(err)
	}
	if l, _ := st3.sourceViews(); l[0].State != "none" || l[0].Skip { // nie doradzamy pomijania
		t.Fatalf("%+v", l[0])
	}
}
