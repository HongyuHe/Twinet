package render

import (
	"strings"
	"testing"

	"github.com/HongyuHe/twinet/internal/model"
)

// ixpRegionTopology is the shape that exposed the bug: region r0 has student
// ASes 3-6, but only 3 and 5 are members of exchange 141. Staff AS 1 is also a
// member and is AS 4's provider, so it relays AS 4's prefix into the exchange,
// where AS 3 hears the path "1 4". AS 14 is a member from another region.
func ixpRegionTopology() *model.Topology {
	ixp := &model.Device{ID: "as141/RS", ASN: 141, Kind: model.KindRouter}
	router := func(asn int, member bool) *model.Device {
		d := &model.Device{ID: model.DeviceID(asn, "R"), ASN: asn, Name: "R", Kind: model.KindRouter}
		if member {
			i := &model.Iface{Device: d, Name: "ixp_141", Role: model.RoleIXPLink}
			peer := &model.Iface{Device: ixp, Name: "as-member", Role: model.RoleIXPLink}
			i.Peer, peer.Peer = peer, i
			d.Ifaces = []*model.Iface{i}
		}
		return d
	}
	as := func(asn int, role model.ASRole, region string, member bool) *model.AS {
		return &model.AS{ASN: asn, Role: role, Region: region, Devices: []*model.Device{router(asn, member)}}
	}
	return &model.Topology{ASes: map[int]*model.AS{
		1:   as(1, model.RoleStaff, "r0", true),
		3:   as(3, model.RoleStudent, "r0", true),
		4:   as(4, model.RoleStudent, "r0", false),
		5:   as(5, model.RoleStudent, "r0", true),
		6:   as(6, model.RoleStudent, "r0", false),
		14:  as(14, model.RoleStudent, "r1", true),
		141: {ASN: 141, Role: model.RoleIXP, Devices: []*model.Device{ixp}},
	}}
}

// The in-region filter must name every other student AS of the region, as the
// grader's ixpInRegion does, not only those attached to this exchange. The
// announcement tags must still go to members only.
func TestIXPPolicyInRegionFilterCoversNonMembers(t *testing.T) {
	top := ixpRegionTopology()
	config := ixpPolicy(top, top.ASes[3], []ext{{asn: 141, ixp: true}}, false)
	for _, want := range []string{
		"bgp as-path access-list IXP-141-REGION permit _(4|5|6)_\n",
		"bgp as-path access-list IXP-141-REGION permit ^(4|5|6)$\n",
		" set community 141:1 141:5 141:14\n",
	} {
		if !strings.Contains(config, want) {
			t.Fatalf("IXP policy is missing %q:\n%s", want, config)
		}
	}
}

func TestBirdIXPPolicyInRegionCoversNonMembers(t *testing.T) {
	recipients, sameRegion := birdIXPPolicyMembers(ixpRegionTopology(), 3, 141, "r0")
	if got, want := recipients, []int{1, 5, 14}; !equalInts(got, want) {
		t.Fatalf("recipients=%v want=%v", got, want)
	}
	if got, want := sameRegion, []int{4, 5, 6}; !equalInts(got, want) {
		t.Fatalf("same region=%v want=%v", got, want)
	}
}
