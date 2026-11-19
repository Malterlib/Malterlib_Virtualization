// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "../Source/Malterlib_Virtualization_IsolatedNetworkFilter.h"

#include <Mib/Container/Vector>

using namespace NMib;
using namespace NMib::NContainer;
using namespace NMib::NStr;
using namespace NMib::NVirtualization::NPrivate;

namespace NTestVirtualizationIsolatedNetworkFilter
{
	constexpr uint16 gc_EtherTypeIPv4 = 0x0800;
	constexpr uint16 gc_EtherTypeARP = 0x0806;
	constexpr uint16 gc_EtherTypeIPv6 = 0x86DD;
	constexpr uint16 gc_EtherTypeVLAN = 0x8100;
	constexpr uint8 gc_ProtocolICMP = 1;
	constexpr uint8 gc_ProtocolTCP = 6;
	constexpr uint8 gc_ProtocolUDP = 17;
	constexpr uint8 gc_TCPFlagFIN = 0x01;
	constexpr uint8 gc_TCPFlagSYN = 0x02;
	constexpr uint8 gc_TCPFlagRST = 0x04;
	constexpr uint8 gc_TCPFlagPSH = 0x08;
	constexpr uint8 gc_ICMPTypeEchoReply = 0;
	constexpr uint8 gc_ICMPTypeDestinationUnreachable = 3;
	constexpr uint8 gc_ICMPTypeTimeExceeded = 11;
	constexpr uint8 gc_TCPFlagACK = 0x10;

	constexpr uint32 fg_IPv4(uint32 _First, uint32 _Second, uint32 _Third, uint32 _Fourth)
	{
		return (_First << 24) | (_Second << 16) | (_Third << 8) | _Fourth;
	}

	constexpr uint32 gc_Gateway = fg_IPv4(192, 168, 200, 1);
	constexpr uint32 gc_Guest = fg_IPv4(192, 168, 200, 2);
	constexpr uint32 gc_Internet = fg_IPv4(17, 253, 144, 10);

	struct CFrame
	{
		uint16 m_EtherType = gc_EtherTypeIPv4;
		uint32 m_Source = 0;
		uint32 m_Destination = 0;
		uint16 m_SourcePort = 0;
		uint16 m_DestinationPort = 0;
		uint16 m_FragmentOffset = 0;
		uint8 m_Protocol = gc_ProtocolTCP;
		uint8 m_TCPFlags = gc_TCPFlagACK;
	};

	void fg_Write16(TCVector<uint8> &o_Frame, umint _Offset, uint16 _Value)
	{
		o_Frame[_Offset] = uint8(_Value >> 8);
		o_Frame[_Offset + 1] = uint8(_Value);
	}

	void fg_Write32(TCVector<uint8> &o_Frame, umint _Offset, uint32 _Value)
	{
		fg_Write16(o_Frame, _Offset, uint16(_Value >> 16));
		fg_Write16(o_Frame, _Offset + 2, uint16(_Value));
	}

	TCVector<uint8> fg_BuildFrame(CFrame const &_Frame)
	{
		umint TransportSize = _Frame.m_Protocol == gc_ProtocolTCP ? 20 : 8;

		TCVector<uint8> Frame;
		Frame.f_SetLen(14 + 20 + TransportSize);
		for (auto &Byte : Frame)
			Byte = 0;

		fg_Write16(Frame, 12, _Frame.m_EtherType);

		Frame[14] = 0x45;
		fg_Write16(Frame, 16, uint16(20 + TransportSize));
		fg_Write16(Frame, 20, _Frame.m_FragmentOffset);
		Frame[22] = 64;
		Frame[23] = _Frame.m_Protocol;
		fg_Write32(Frame, 26, _Frame.m_Source);
		fg_Write32(Frame, 30, _Frame.m_Destination);

		if (_Frame.m_Protocol == gc_ProtocolTCP || _Frame.m_Protocol == gc_ProtocolUDP)
		{
			fg_Write16(Frame, 34, _Frame.m_SourcePort);
			fg_Write16(Frame, 36, _Frame.m_DestinationPort);
		}

		if (_Frame.m_Protocol == gc_ProtocolTCP)
		{
			Frame[34 + 12] = 0x50;
			Frame[34 + 13] = _Frame.m_TCPFlags;
		}

		return Frame;
	}

	// The ICMP quote includes the original IPv4 header and the first eight bytes of the TCP segment.
	TCVector<uint8> fg_BuildICMP(uint32 _Source, uint8 _Type, uint32 _QuotedSource, uint32 _QuotedDestination)
	{
		auto Quoted = fg_BuildFrame({.m_Source = _QuotedSource, .m_Destination = _QuotedDestination, .m_SourcePort = 50123, .m_DestinationPort = 443});
		constexpr umint c_QuotedSize = 20 + 8;
		constexpr umint c_ICMPSize = 8 + c_QuotedSize;

		TCVector<uint8> Frame;
		Frame.f_SetLen(14 + 20 + c_ICMPSize);
		for (auto &Byte : Frame)
			Byte = 0;

		fg_Write16(Frame, 12, gc_EtherTypeIPv4);

		Frame[14] = 0x45;
		fg_Write16(Frame, 16, uint16(20 + c_ICMPSize));
		Frame[22] = 64;
		Frame[23] = gc_ProtocolICMP;
		fg_Write32(Frame, 26, _Source);
		fg_Write32(Frame, 30, gc_Guest);

		Frame[34] = _Type;
		if (_Type == gc_ICMPTypeDestinationUnreachable)
		{
			Frame[35] = 4; // Code 4 reports that fragmentation is needed and includes the next-hop MTU.
			fg_Write16(Frame, 34 + 6, 1400);
		}

		for (umint iByte = 0; iByte < c_QuotedSize; ++iByte)
			Frame[34 + 8 + iByte] = Quoted[14 + iByte];

		return Frame;
	}

	bool fg_ToGuestICMP(CIsolatedNetworkFilter &_Filter, uint32 _Source, uint8 _Type, uint32 _QuotedSource, uint32 _QuotedDestination)
	{
		auto Frame = fg_BuildICMP(_Source, _Type, _QuotedSource, _QuotedDestination);
		return _Filter.f_AllowToGuest(Frame.f_GetArray(), Frame.f_GetLen(), 0.0);
	}

	bool fg_FromGuest(CIsolatedNetworkFilter &_Filter, CFrame const &_Frame, fp64 _Now = 0.0)
	{
		auto Frame = fg_BuildFrame(_Frame);
		return _Filter.f_AllowFromGuest(Frame.f_GetArray(), Frame.f_GetLen(), _Now);
	}

	bool fg_ToGuest(CIsolatedNetworkFilter &_Filter, CFrame const &_Frame, fp64 _Now = 0.0)
	{
		auto Frame = fg_BuildFrame(_Frame);
		return _Filter.f_AllowToGuest(Frame.f_GetArray(), Frame.f_GetLen(), _Now);
	}

	CFrame fg_GuestTCP(uint32 _Destination, uint16 _DestinationPort, uint16 _SourcePort = 50123, uint8 _Flags = gc_TCPFlagACK)
	{
		return {.m_Source = gc_Guest, .m_Destination = _Destination, .m_SourcePort = _SourcePort, .m_DestinationPort = _DestinationPort, .m_TCPFlags = _Flags};
	}

	CFrame fg_GuestUDP(uint32 _Destination, uint16 _DestinationPort, uint16 _SourcePort = 50123)
	{
		return {.m_Source = gc_Guest, .m_Destination = _Destination, .m_SourcePort = _SourcePort, .m_DestinationPort = _DestinationPort, .m_Protocol = gc_ProtocolUDP};
	}

	CFrame fg_HostTCP(uint16 _HostPort, uint16 _GuestPort, uint8 _Flags)
	{
		return {.m_Source = gc_Gateway, .m_Destination = gc_Guest, .m_SourcePort = _HostPort, .m_DestinationPort = _GuestPort, .m_TCPFlags = _Flags};
	}
}

using namespace NTestVirtualizationIsolatedNetworkFilter;

struct CVirtualization_IsolatedNetworkFilter_Tests : public NMib::NTest::CTest
{
	void f_DoTests();
};

void CVirtualization_IsolatedNetworkFilter_Tests::f_DoTests()
{
	DMibTestSuite("Isolated Network Filter")
	{
		DMibTestCategory("Restricted Addresses")
		{
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(0, 0, 0, 0)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(10, 1, 2, 3)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(100, 64, 0, 1)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(100, 127, 255, 255)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(127, 0, 0, 1)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(169, 254, 1, 1)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(172, 16, 0, 5)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(172, 31, 255, 255)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(192, 0, 0, 9)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(192, 168, 1, 10)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(198, 19, 0, 1)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(224, 0, 0, 251)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(240, 0, 0, 1)));
			DMibExpectTrue(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(255, 255, 255, 255)));

			DMibExpectFalse(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(11, 0, 0, 0)));
			DMibExpectFalse(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(100, 63, 255, 255)));
			DMibExpectFalse(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(100, 128, 0, 0)));
			DMibExpectFalse(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(172, 15, 255, 255)));
			DMibExpectFalse(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(172, 32, 0, 0)));
			DMibExpectFalse(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(192, 0, 1, 0)));
			DMibExpectFalse(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(198, 17, 255, 255)));
			DMibExpectFalse(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(198, 20, 0, 0)));
			DMibExpectFalse(CIsolatedNetworkFilter::fs_IsRestrictedAddress(fg_IPv4(223, 255, 255, 255)));
			DMibExpectFalse(CIsolatedNetworkFilter::fs_IsRestrictedAddress(gc_Internet));
		};

		DMibTestCategory("Subnet Used By Host")
		{
			constexpr uint32 c_SubnetMask = 0xFFFFFF00;
			constexpr uint32 c_Gateway = fg_IPv4(192, 168, 130, 1);

			auto fIsUsed = [&](TCVector<CIsolatedNetworkFilter::CHostNetwork> const &_HostNetworks)
				{
					return CIsolatedNetworkFilter::fs_IsSubnetUsedByHost(c_Gateway, c_SubnetMask, _HostNetworks);
				}
			;

			DMibExpectFalse(fIsUsed({}));
			DMibExpectTrue(fIsUsed({{.m_Address = fg_IPv4(192, 168, 130, 20), .m_Mask = 0xFFFFFF00}}));
			DMibExpectTrue(fIsUsed({{.m_Address = fg_IPv4(192, 168, 0, 20), .m_Mask = 0xFFFF0000}}));
			DMibExpectTrue(fIsUsed({{.m_Address = fg_IPv4(192, 168, 130, 6), .m_Mask = 0xFFFFFFFC}}));
			DMibExpectFalse(fIsUsed({{.m_Address = fg_IPv4(192, 168, 131, 20), .m_Mask = 0xFFFFFF00}}));
		};

		DMibTestCategory("Free Gateway Addresses")
		{
			constexpr uint32 c_FirstCandidate = 5;

			TCVector<uint32> AllGateways = CIsolatedNetworkFilter::fs_GetFreeGatewayAddresses(c_FirstCandidate, {});

			{
				DMibTestPath("Every Candidate Once");

				DMibAssert(AllGateways.f_GetLen(), ==, CIsolatedNetworkFilter::mc_nCandidateSubnets);

				TCVector<uint32> ExpectedGateways;
				for (uint32 iSubnet = 0; iSubnet < CIsolatedNetworkFilter::mc_nCandidateSubnets; ++iSubnet)
					ExpectedGateways.f_Insert(fg_IPv4(192, 168, 128 + iSubnet, 1));

				TCVector<uint32> Sorted = AllGateways;
				Sorted.f_Sort();
				DMibExpect(Sorted, ==, ExpectedGateways);
			}

			{
				DMibTestPath("Free Subnet Tried Last");

				// Leave only the last candidate free. Filter out occupied subnets before applying the limit on startup attempts.
				TCVector<CIsolatedNetworkFilter::CHostNetwork> HostNetworks;
				for (umint iGateway = 0; iGateway + 1 < AllGateways.f_GetLen(); ++iGateway)
					HostNetworks.f_Insert({.m_Address = AllGateways[iGateway] + 9, .m_Mask = 0xFFFFFF00});

				TCVector<uint32> Gateways = CIsolatedNetworkFilter::fs_GetFreeGatewayAddresses(c_FirstCandidate, HostNetworks);
				DMibAssert(Gateways.f_GetLen(), ==, 1);
				DMibExpect(Gateways[0], ==, AllGateways.f_GetLast());
			}

			{
				DMibTestPath("Host Network Covers Every Candidate");

				DMibExpectTrue(CIsolatedNetworkFilter::fs_GetFreeGatewayAddresses(c_FirstCandidate, {{.m_Address = fg_IPv4(192, 168, 0, 20), .m_Mask = 0xFFFF0000}}).f_IsEmpty());
			}
		};

		DMibTestCategory("From Guest")
		{
			CIsolatedNetworkFilter Filter(gc_Gateway);
			Filter.f_SetHostNetworks({});

			{
				DMibTestPath("Link Layer");
				DMibExpectTrue(fg_FromGuest(Filter, {.m_EtherType = gc_EtherTypeARP}));
				DMibExpectFalse(fg_FromGuest(Filter, {.m_EtherType = gc_EtherTypeIPv6, .m_Destination = gc_Internet}));
				DMibExpectFalse(fg_FromGuest(Filter, {.m_EtherType = gc_EtherTypeVLAN, .m_Destination = gc_Internet}));

				uint8 ShortFrame[13] = {};
				DMibExpectFalse(Filter.f_AllowFromGuest(ShortFrame, sizeof(ShortFrame), 0.0));

				auto Truncated = fg_BuildFrame(fg_GuestTCP(gc_Internet, 443));
				DMibExpectFalse(Filter.f_AllowFromGuest(Truncated.f_GetArray(), 14 + 19, 0.0));
				DMibExpectFalse(Filter.f_AllowFromGuest(Truncated.f_GetArray(), Truncated.f_GetLen() - 1, 0.0));
			}

			{
				DMibTestPath("Gateway Services");
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestUDP(0xFFFFFFFF, 67, 68)));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestUDP(gc_Gateway, 67, 68)));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestUDP(gc_Gateway, 53)));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 53)));
			}

			{
				DMibTestPath("Gateway Blocked");
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 22, 50123, gc_TCPFlagSYN)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 47999, 50123, gc_TCPFlagSYN)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestUDP(gc_Gateway, 5353)));
				DMibExpectFalse(fg_FromGuest(Filter, {.m_Source = gc_Guest, .m_Destination = gc_Gateway, .m_Protocol = gc_ProtocolICMP}));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestUDP(0xFFFFFFFF, 137)));

				// Leave the UDP port bytes in place. The fragment offset must prevent the filter from interpreting them as a DNS request.
				auto Fragment = fg_GuestUDP(gc_Gateway, 53);
				Fragment.m_FragmentOffset = 185;
				DMibExpectFalse(fg_FromGuest(Filter, Fragment));
			}

			{
				DMibTestPath("Restricted Destinations");
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(fg_IPv4(10, 1, 2, 3), 80)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(fg_IPv4(172, 16, 0, 5), 80)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(fg_IPv4(192, 168, 200, 3), 80)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(fg_IPv4(192, 168, 64, 1), 47999)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(fg_IPv4(169, 254, 1, 1), 80)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(fg_IPv4(127, 0, 0, 1), 80)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestUDP(fg_IPv4(224, 0, 0, 251), 5353)));
			}

			{
				DMibTestPath("Internet");
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Internet, 443, 50123, gc_TCPFlagSYN)));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestUDP(fg_IPv4(8, 8, 8, 8), 53)));
				DMibExpectTrue(fg_FromGuest(Filter, {.m_Source = gc_Guest, .m_Destination = gc_Internet, .m_Protocol = gc_ProtocolICMP}));

				auto Fragment = fg_GuestUDP(gc_Internet, 443);
				Fragment.m_FragmentOffset = 185;
				DMibExpectTrue(fg_FromGuest(Filter, Fragment));
			}

			{
				DMibTestPath("Host Addresses");
				constexpr uint32 c_HostPublicAddress = fg_IPv4(203, 0, 113, 7);

				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(c_HostPublicAddress, 22)));

				Filter.f_SetHostNetworks({{.m_Address = c_HostPublicAddress, .m_Mask = 0xFFFFFFFF}});

				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(c_HostPublicAddress, 22)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestUDP(c_HostPublicAddress, 53)));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Internet, 443)));
			}

			{
				DMibTestPath("Host Networks");
				constexpr uint32 c_HostPublicAddress = fg_IPv4(198, 51, 100, 7);
				constexpr uint32 c_LocalNetworkPeer = fg_IPv4(198, 51, 100, 200);

				Filter.f_SetHostNetworks({{.m_Address = c_HostPublicAddress, .m_Mask = 0xFFFFFF00}});

				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(c_HostPublicAddress, 22)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(c_LocalNetworkPeer, 445, 50123, gc_TCPFlagSYN)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestUDP(c_LocalNetworkPeer, 53)));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(fg_IPv4(198, 51, 101, 1), 443)));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Internet, 443)));
			}

			{
				DMibTestPath("Host Networks Unknown");
				Filter.f_SetHostNetworksUnknown();

				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Internet, 443, 50123, gc_TCPFlagSYN)));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestUDP(fg_IPv4(8, 8, 8, 8), 53)));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestUDP(gc_Gateway, 53)));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestUDP(0xFFFFFFFF, 67, 68)));
				DMibExpectTrue(fg_FromGuest(Filter, {.m_EtherType = gc_EtherTypeARP}));

				CIsolatedNetworkFilter NewFilter(gc_Gateway);
				DMibExpectFalse(fg_FromGuest(NewFilter, fg_GuestTCP(gc_Internet, 443, 50123, gc_TCPFlagSYN)));

				Filter.f_SetHostNetworks({});
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Internet, 443, 50123, gc_TCPFlagSYN)));
			}
		};

		DMibTestCategory("To Guest")
		{
			CIsolatedNetworkFilter Filter(gc_Gateway);

			DMibExpectTrue(fg_ToGuest(Filter, {.m_EtherType = gc_EtherTypeARP}));
			DMibExpectFalse(fg_ToGuest(Filter, {.m_EtherType = gc_EtherTypeIPv6, .m_Source = gc_Internet, .m_Destination = gc_Guest}));
			DMibExpectTrue(fg_ToGuest(Filter, {.m_Source = gc_Internet, .m_Destination = gc_Guest, .m_SourcePort = 443, .m_DestinationPort = 50123}));
			DMibExpectTrue(fg_ToGuest(Filter, {.m_Source = gc_Gateway, .m_Destination = gc_Guest, .m_SourcePort = 53, .m_DestinationPort = 50123, .m_Protocol = gc_ProtocolUDP}));
			DMibExpectFalse(fg_ToGuest(Filter, {.m_Source = fg_IPv4(192, 168, 200, 3), .m_Destination = gc_Guest, .m_SourcePort = 80, .m_DestinationPort = 22}));
			DMibExpectFalse(fg_ToGuest(Filter, {.m_Source = fg_IPv4(10, 0, 0, 1), .m_Destination = gc_Guest, .m_SourcePort = 80, .m_DestinationPort = 22}));

			{
				DMibTestPath("ICMP Errors From Restricted Addresses");
				constexpr uint32 c_Router = fg_IPv4(192, 168, 1, 1);
				constexpr uint32 c_HostNetworkPeer = fg_IPv4(203, 0, 113, 50);

				DMibExpectFalse(fg_ToGuestICMP(Filter, c_Router, gc_ICMPTypeDestinationUnreachable, gc_Guest, gc_Internet));

				Filter.f_SetHostNetworks({{.m_Address = fg_IPv4(203, 0, 113, 7), .m_Mask = 0xFFFFFF00}});

				DMibExpectTrue(fg_ToGuestICMP(Filter, c_Router, gc_ICMPTypeDestinationUnreachable, gc_Guest, gc_Internet));
				DMibExpectTrue(fg_ToGuestICMP(Filter, fg_IPv4(100, 64, 0, 1), gc_ICMPTypeTimeExceeded, gc_Guest, gc_Internet));
				DMibExpectTrue(fg_ToGuestICMP(Filter, gc_Internet, gc_ICMPTypeEchoReply, gc_Guest, gc_Internet));

				DMibExpectFalse(fg_ToGuestICMP(Filter, c_Router, gc_ICMPTypeEchoReply, gc_Guest, gc_Internet));
				DMibExpectFalse(fg_ToGuestICMP(Filter, c_Router, gc_ICMPTypeDestinationUnreachable, gc_Guest, fg_IPv4(10, 1, 2, 3)));
				DMibExpectFalse(fg_ToGuestICMP(Filter, c_Router, gc_ICMPTypeDestinationUnreachable, gc_Guest, c_HostNetworkPeer));
				DMibExpectFalse(fg_ToGuestICMP(Filter, c_Router, gc_ICMPTypeDestinationUnreachable, fg_IPv4(192, 168, 200, 3), gc_Internet));

				auto Fragment = fg_BuildICMP(c_Router, gc_ICMPTypeDestinationUnreachable, gc_Guest, gc_Internet);
				// Keep the ICMP payload identical so only the fragment offset distinguishes the two cases.
				Fragment[20] = 0x20;
				DMibExpectTrue(Filter.f_AllowToGuest(Fragment.f_GetArray(), Fragment.f_GetLen(), 0.0));
				Fragment[21] = 1;
				DMibExpectFalse(Filter.f_AllowToGuest(Fragment.f_GetArray(), Fragment.f_GetLen(), 0.0));
			}
		};

		DMibTestCategory("Host Connections")
		{
			CIsolatedNetworkFilter Filter(gc_Gateway);

			{
				DMibTestPath("Before Connection");
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50000, 22, gc_TCPFlagSYN | gc_TCPFlagACK), 1.0));
			}

			{
				DMibTestPath("Host Opens");
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50000, 22, gc_TCPFlagSYN), 2.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50000, 22, gc_TCPFlagSYN | gc_TCPFlagACK), 3.0));
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50000, 22, gc_TCPFlagACK), 4.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50000, 22), 5.0));
			}

			{
				DMibTestPath("Guest Connection Requests");
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50000, 22, gc_TCPFlagSYN), 5.0));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50000, 22, gc_TCPFlagSYN | gc_TCPFlagPSH), 5.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50000, 22), 5.0));
			}

			{
				DMibTestPath("Other Ports");
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50001, 22), 5.0));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50000, 23), 5.0));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestUDP(gc_Gateway, 50000, 22), 5.0));

				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50002, 22, gc_TCPFlagACK), 6.0));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50002, 22), 6.0));
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50003, 22, gc_TCPFlagSYN | gc_TCPFlagACK), 6.0));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50003, 22), 6.0));
			}

			{
				DMibTestPath("Idle Connection");
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50000, 22), 100000.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50000, 22), 100001.0));
			}

			{
				DMibTestPath("Closed By Both Ends");
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50010, 22, gc_TCPFlagSYN), 10.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50010, 22, gc_TCPFlagSYN | gc_TCPFlagACK), 10.0));
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50010, 22, gc_TCPFlagFIN | gc_TCPFlagACK), 11.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50010, 22, gc_TCPFlagFIN | gc_TCPFlagACK), 12.0));
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50010, 22, gc_TCPFlagACK), 12.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50010, 22, gc_TCPFlagFIN | gc_TCPFlagACK), 131.0));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50010, 22), 133.0));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50010, 22), 134.0));
			}

			{
				DMibTestPath("Reopened Port Pair");
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50014, 22, gc_TCPFlagSYN), 10.0));
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50014, 22, gc_TCPFlagFIN | gc_TCPFlagACK), 11.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50014, 22, gc_TCPFlagFIN | gc_TCPFlagACK), 12.0));
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50014, 22, gc_TCPFlagSYN), 50.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50014, 22, gc_TCPFlagSYN | gc_TCPFlagACK), 50.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50014, 22), 100000.0));

				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50010, 22, gc_TCPFlagSYN), 200.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50010, 22, gc_TCPFlagSYN | gc_TCPFlagACK), 200.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50010, 22), 100000.0));
			}

			{
				DMibTestPath("Half Closed");
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50011, 22, gc_TCPFlagSYN), 10.0));
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50011, 22, gc_TCPFlagFIN | gc_TCPFlagACK), 11.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50011, 22), 100000.0));
			}

			{
				DMibTestPath("Reset");
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50012, 22, gc_TCPFlagSYN), 10.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50012, 22, gc_TCPFlagRST | gc_TCPFlagACK), 11.0));
				DMibExpectTrue(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50012, 22, gc_TCPFlagRST), 130.0));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50012, 22), 132.0));

				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50013, 22, gc_TCPFlagSYN), 10.0));
				DMibExpectTrue(fg_ToGuest(Filter, fg_HostTCP(50013, 22, gc_TCPFlagRST), 11.0));
				DMibExpectFalse(fg_FromGuest(Filter, fg_GuestTCP(gc_Gateway, 50013, 22), 132.0));
			}

			{
				DMibTestPath("Capacity");
				CIsolatedNetworkFilter CapacityFilter(gc_Gateway);
				constexpr uint16 c_FirstHostPort = 10000;
				constexpr uint16 c_nConnections = 1024;

				bool bAllAllowed = true;
				for (uint16 iConnection = 0; iConnection < c_nConnections; ++iConnection)
					bAllAllowed = fg_ToGuest(CapacityFilter, fg_HostTCP(c_FirstHostPort + iConnection, 22, gc_TCPFlagSYN), 1000.0 + iConnection * 0.001) && bAllAllowed;

				DMibExpectTrue(bAllAllowed);

				DMibExpectTrue(fg_FromGuest(CapacityFilter, fg_GuestTCP(gc_Gateway, c_FirstHostPort + 500, 22, gc_TCPFlagRST | gc_TCPFlagACK), 1002.0));
				DMibExpectTrue(fg_ToGuest(CapacityFilter, fg_HostTCP(c_FirstHostPort + c_nConnections, 22, gc_TCPFlagSYN), 1200.0));
				DMibExpectFalse(fg_FromGuest(CapacityFilter, fg_GuestTCP(gc_Gateway, c_FirstHostPort + 500, 22), 1200.0));
				DMibExpectTrue(fg_FromGuest(CapacityFilter, fg_GuestTCP(gc_Gateway, c_FirstHostPort, 22), 1200.0));

				DMibExpectTrue(fg_ToGuest(CapacityFilter, fg_HostTCP(c_FirstHostPort + c_nConnections + 1, 22, gc_TCPFlagSYN), 1201.0));
				DMibExpectFalse(fg_FromGuest(CapacityFilter, fg_GuestTCP(gc_Gateway, c_FirstHostPort + 1, 22), 1201.0));
				DMibExpectTrue(fg_FromGuest(CapacityFilter, fg_GuestTCP(gc_Gateway, c_FirstHostPort, 22), 1201.0));
				DMibExpectTrue(fg_FromGuest(CapacityFilter, fg_GuestTCP(gc_Gateway, c_FirstHostPort + 2, 22), 1201.0));
				DMibExpectTrue(fg_FromGuest(CapacityFilter, fg_GuestTCP(gc_Gateway, c_FirstHostPort + c_nConnections + 1, 22), 1201.0));
			}
		};
	};
}

DMibTestRegister(CVirtualization_IsolatedNetworkFilter_Tests, Malterlib::Virtualization);
