package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Network is a validated VNet prefix shared by configuration and device setup.
type Network struct {
	prefix    netip.Prefix
	broadcast netip.Addr
}

func ParseNetwork(cidr string) (Network, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.String() != cidr {
		return Network{}, errors.New("must be a canonical private IPv4 CIDR")
	}
	if prefix.Bits() > 30 {
		return Network{}, errors.New("must contain at least two usable addresses")
	}
	// A private base alone does not exclude supernets such as 10.0.0.0/7.
	last := prefix.Addr().As4()
	hostMask := ^uint32(0) >> prefix.Bits()
	binary.BigEndian.PutUint32(last[:], binary.BigEndian.Uint32(last[:])|hostMask)
	broadcast := netip.AddrFrom4(last)
	if !prefix.Addr().IsPrivate() || !broadcast.IsPrivate() {
		return Network{}, errors.New("must be a private IPv4 CIDR")
	}
	return Network{prefix: prefix, broadcast: broadcast}, nil
}

func (network Network) ParseHost(source string) (netip.Addr, error) {
	address, err := netip.ParseAddr(source)
	if err != nil || !address.Is4() || address.String() != source {
		return netip.Addr{}, errors.New("must be a canonical IPv4 address")
	}
	if !network.prefix.Contains(address) {
		return netip.Addr{}, errors.New("must belong to virtual_network.cidr")
	}
	if address == network.prefix.Addr() || address == network.broadcast {
		return netip.Addr{}, errors.New("must be a usable host address")
	}
	return address, nil
}
