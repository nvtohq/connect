package main

import (
	"encoding/json"
	"testing"
)

func TestValidDisk(t *testing.T) {
	for s, want := range map[string]bool{
		"disk3": true, "disk3s7": true, "disk12s1": true,
		"disk": false, "disk3;rm": false, "disk3 s1": false, "/dev/disk3": false, "": false, "disk3$(x)": false,
	} {
		if got := validDisk(s); got != want {
			t.Errorf("validDisk(%q) = %v", s, got)
		}
	}
}

// The shape diskutil apfs list -plist has once plutil turns it into JSON:
// an old private volume on the machine's disk, and the image's volume of
// the same name in a container of its own, which is not the old one.
func TestOldVolume(t *testing.T) {
	raw := `{"Containers":[{"ContainerReference":"disk5","Volumes":[
		{"Name":"NVTO Private","DeviceIdentifier":"disk5s1","Locked":false}]},
		{"ContainerReference":"disk3","Volumes":[
		{"Name":"Macintosh HD","DeviceIdentifier":"disk3s1","Locked":false},
		{"Name":"NVTO Private","DeviceIdentifier":"disk3s7","Locked":true,"Encryption":true}]}]}`
	var l apfsList
	if err := json.Unmarshal([]byte(raw), &l); err != nil {
		t.Fatal(err)
	}
	if dev, locked := l.oldVolume("disk3"); dev != "disk3s7" || !locked {
		t.Errorf("oldVolume(disk3) = %q, %v", dev, locked)
	}
	if dev, _ := l.oldVolume("disk4"); dev != "" {
		t.Errorf("oldVolume(disk4) = %q", dev)
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote(`a'b`); got != `'a'\''b'` {
		t.Errorf("shellQuote = %s", got)
	}
}
