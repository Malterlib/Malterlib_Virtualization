// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Virtualization_IsolatedNetworkFilter.h"

namespace NMib::NVirtualization::NPrivate
{
	namespace
	{
		constexpr umint gc_EthernetHeaderSize = 14;
		constexpr umint gc_MinIPv4HeaderSize = 20;
		constexpr uint16 gc_EtherTypeIPv4 = 0x0800;
		constexpr uint16 gc_EtherTypeARP = 0x0806;
		constexpr uint8 gc_ProtocolICMP = 1;
		constexpr uint8 gc_ProtocolTCP = 6;
		constexpr uint8 gc_ProtocolUDP = 17;
		constexpr uint8 gc_ICMPTypeDestinationUnreachable = 3;
		constexpr uint8 gc_ICMPTypeTimeExceeded = 11;
		constexpr umint gc_ICMPHeaderSize = 8;
		constexpr uint8 gc_TCPFlagFIN = 0x01;
		constexpr uint8 gc_TCPFlagSYN = 0x02;
		constexpr uint8 gc_TCPFlagRST = 0x04;
		constexpr uint8 gc_TCPFlagACK = 0x10;
		constexpr uint16 gc_PortDNS = 53;
		constexpr uint16 gc_PortDHCPServer = 67;
		constexpr uint32 gc_LimitedBroadcastAddress = 0xFFFFFFFF;

		struct CIPv4Packet
		{
			uint32 m_Source = 0;
			uint32 m_Destination = 0;
			uint8 const *m_pTransport = nullptr; // The pointer is null on noninitial IPv4 fragments.
			umint m_TransportSize = 0;
			uint16 m_SourcePort = 0;
			uint16 m_DestinationPort = 0;
			uint8 m_Protocol = 0;
			uint8 m_TCPFlags = 0;
			bool m_bHasPorts = false;            // Only the initial fragment of a TCP or UDP datagram contains ports.
		};

		uint16 fg_Read16(uint8 const *_pData)
		{
			return uint16((uint16(_pData[0]) << 8) | _pData[1]);
		}

		uint32 fg_Read32(uint8 const *_pData)
		{
			return (uint32(_pData[0]) << 24) | (uint32(_pData[1]) << 16) | (uint32(_pData[2]) << 8) | uint32(_pData[3]);
		}

		// Returns false if the frame lacks an IPv4 header or the IPv4 total length falls outside the header and frame bounds.
		bool fg_ParseIPv4(uint8 const *_pFrame, umint _Size, CIPv4Packet &o_Packet)
		{
			if (_Size < gc_EthernetHeaderSize + gc_MinIPv4HeaderSize)
				return false;

			uint8 const *pHeader = _pFrame + gc_EthernetHeaderSize;
			if ((pHeader[0] >> 4) != 4)
				return false;

			umint HeaderSize = umint(pHeader[0] & 0xF) * 4;
			umint TotalLength = fg_Read16(pHeader + 2);
			if (HeaderSize < gc_MinIPv4HeaderSize || TotalLength < HeaderSize || gc_EthernetHeaderSize + TotalLength > _Size)
				return false;

			o_Packet.m_Protocol = pHeader[9];
			o_Packet.m_Source = fg_Read32(pHeader + 12);
			o_Packet.m_Destination = fg_Read32(pHeader + 16);

			bool bFirstFragment = (fg_Read16(pHeader + 6) & 0x1FFF) == 0;
			if (!bFirstFragment)
				return true;

			uint8 const *pTransport = pHeader + HeaderSize;
			umint TransportSize = TotalLength - HeaderSize;
			o_Packet.m_pTransport = pTransport;
			o_Packet.m_TransportSize = TransportSize;

			if ((o_Packet.m_Protocol == gc_ProtocolUDP && TransportSize >= 8) || (o_Packet.m_Protocol == gc_ProtocolTCP && TransportSize >= 20))
			{
				o_Packet.m_SourcePort = fg_Read16(pTransport);
				o_Packet.m_DestinationPort = fg_Read16(pTransport + 2);
				if (o_Packet.m_Protocol == gc_ProtocolTCP)
					o_Packet.m_TCPFlags = pTransport[13];

				o_Packet.m_bHasPorts = true;
			}

			return true;
		}

		uint32 fg_HostConnectionKey(uint16 _HostPort, uint16 _GuestPort)
		{
			return (uint32(_HostPort) << 16) | _GuestPort;
		}
	}

	// _GatewayAddress is the IPv4 address in host byte order that serves DHCP and DNS to the guest.
	CIsolatedNetworkFilter::CIsolatedNetworkFilter(uint32 _GatewayAddress)
		: mp_GatewayAddress(_GatewayAddress)
	{
	}

	bool CIsolatedNetworkFilter::fs_IsRestrictedAddress(uint32 _Address)
	{
		struct CRange
		{
			uint32 m_Network;
			uint32 m_Mask;
		};

		static constexpr CRange c_Ranges[] =
			{
				{0x00000000, 0xFF000000} // 0.0.0.0/8
				, {0x0A000000, 0xFF000000} // 10.0.0.0/8
				, {0x64400000, 0xFFC00000} // 100.64.0.0/10
				, {0x7F000000, 0xFF000000} // 127.0.0.0/8
				, {0xA9FE0000, 0xFFFF0000} // 169.254.0.0/16
				, {0xAC100000, 0xFFF00000} // 172.16.0.0/12
				, {0xC0000000, 0xFFFFFF00} // 192.0.0.0/24
				, {0xC0A80000, 0xFFFF0000} // 192.168.0.0/16
				, {0xC6120000, 0xFFFE0000} // 198.18.0.0/15
				, {0xE0000000, 0xE0000000} // 224.0.0.0/4 and 240.0.0.0/4
			}
		;

		for (auto &Range : c_Ranges)
		{
			if ((_Address & Range.m_Mask) == Range.m_Network)
				return true;
		}

		return false;
	}

	// Pass host interface addresses and masks in host byte order. The host can deliver packets addressed to any of its interfaces locally,
	// so the filter drops packets from the guest to these addresses or subnets, except permitted gateway traffic.
	void CIsolatedNetworkFilter::f_SetHostNetworks(NContainer::TCVector<CHostNetwork> &&_Networks)
	{
		mp_HostNetworks = fg_Move(_Networks);
		mp_bHostNetworksKnown = true;
	}

	// Without a host network list, outbound IPv4 is limited to permitted gateway traffic and DHCP broadcasts.
	void CIsolatedNetworkFilter::f_SetHostNetworksUnknown()
	{
		mp_HostNetworks.f_Clear();
		mp_bHostNetworksKnown = false;
	}

	// Pass monotonic seconds as _Now. The filter accepts ARP. When host networks are known, it allows IPv4 to unrestricted addresses outside
	// host interface addresses and subnets. It also allows UDP to the DHCP server port at the gateway or limited broadcast address and TCP or
	// UDP to the gateway DNS port. For other TCP traffic to the gateway, it accepts segments on unexpired port pairs recorded from
	// host-initiated connections and rejects new connection requests. It drops all remaining traffic, including IPv6.
	bool CIsolatedNetworkFilter::f_AllowFromGuest(uint8 const *_pFrame, umint _Size, fp64 _Now)
	{
		if (_Size < gc_EthernetHeaderSize)
			return false;

		uint16 EtherType = fg_Read16(_pFrame + 12);
		if (EtherType == gc_EtherTypeARP)
			return true;

		if (EtherType != gc_EtherTypeIPv4)
			return false;

		CIPv4Packet Packet;
		if (!fg_ParseIPv4(_pFrame, _Size, Packet))
			return false;

		bool bToGateway = Packet.m_Destination == mp_GatewayAddress;

		if (Packet.m_bHasPorts && Packet.m_Protocol == gc_ProtocolUDP && Packet.m_DestinationPort == gc_PortDHCPServer)
		{
			if (bToGateway || Packet.m_Destination == gc_LimitedBroadcastAddress)
				return true;
		}

		if (bToGateway)
		{
			if (!Packet.m_bHasPorts)
				return false;

			if (Packet.m_DestinationPort == gc_PortDNS)
				return true;

			if (Packet.m_Protocol != gc_ProtocolTCP)
				return false;

			// A port pair can outlive a host-initiated connection. A new guest connection on that pair could reach a host listener that reused the port.
			if ((Packet.m_TCPFlags & (gc_TCPFlagSYN | gc_TCPFlagACK)) == gc_TCPFlagSYN)
				return false;

			// Each filter serves one guest. The host checks both IP addresses when matching TCP connections, so a segment from another guest address
			// cannot reach the tracked connection even though the filter keys only on the ports.
			auto *pConnection = mp_HostConnections.f_FindEqual(fg_HostConnectionKey(Packet.m_DestinationPort, Packet.m_SourcePort));
			if (!pConnection)
				return false;

			if (fsp_IsExpired(*pConnection, _Now))
			{
				mp_HostConnections.f_Remove(pConnection);
				return false;
			}

			fsp_UpdateHostConnection(*pConnection, Packet.m_TCPFlags, false, _Now);
			return true;
		}

		return fp_GuestMayReach(Packet.m_Destination);
	}

	// Detects overlap in either direction between a candidate guest subnet and a host interface network.
	bool CIsolatedNetworkFilter::fs_IsSubnetUsedByHost(uint32 _Address, uint32 _SubnetMask, NContainer::TCVector<CHostNetwork> const &_HostNetworks)
	{
		for (auto &Network : _HostNetworks)
		{
			if ((Network.m_Address & _SubnetMask) == (_Address & _SubnetMask))
				return true;

			if ((_Address & Network.m_Mask) == (Network.m_Address & Network.m_Mask))
				return true;
		}

		return false;
	}

	// Returns gateway addresses in trial order for candidate subnets disjoint from the networks in _HostNetworks. _FirstCandidate must be below mc_nCandidateSubnets.
	auto CIsolatedNetworkFilter::fs_GetFreeGatewayAddresses(uint32 _FirstCandidate, NContainer::TCVector<CHostNetwork> const &_HostNetworks) -> NContainer::TCVector<uint32>
	{
		constexpr uint32 c_FirstSubnet = 128;
		constexpr uint32 c_Step = 41; // This step is coprime with mc_nCandidateSubnets so the scan visits every candidate once.

		NContainer::TCVector<uint32> GatewayAddresses;
		for (uint32 iCandidate = 0; iCandidate < mc_nCandidateSubnets; ++iCandidate)
		{
			uint32 SubnetIndex = c_FirstSubnet + (_FirstCandidate + iCandidate * c_Step) % mc_nCandidateSubnets;
			uint32 GatewayAddress = 0xC0A80001 | (SubnetIndex << 8);

			if (!fs_IsSubnetUsedByHost(GatewayAddress, mc_SubnetMask, _HostNetworks))
				GatewayAddresses.f_Insert(GatewayAddress);
		}

		return GatewayAddresses;
	}

	bool CIsolatedNetworkFilter::fp_GuestMayReach(uint32 _Address) const
	{
		if (!mp_bHostNetworksKnown || fs_IsRestrictedAddress(_Address))
			return false;

		for (auto &Network : mp_HostNetworks)
		{
			if ((_Address & Network.m_Mask) == (Network.m_Address & Network.m_Mask))
				return false;
		}

		return true;
	}

	// An ICMP destination-unreachable or time-exceeded message qualifies only if it quotes at least the first 20 bytes of an IPv4 header
	// with _Destination as its source and an address the guest may reach as its destination.
	bool CIsolatedNetworkFilter::fp_IsErrorAboutGuestTraffic(uint8 const *_pICMP, umint _Size, uint32 _Destination) const
	{
		if (_Size < gc_ICMPHeaderSize + gc_MinIPv4HeaderSize)
			return false;

		if (_pICMP[0] != gc_ICMPTypeDestinationUnreachable && _pICMP[0] != gc_ICMPTypeTimeExceeded)
			return false;

		uint8 const *pQuoted = _pICMP + gc_ICMPHeaderSize;
		if ((pQuoted[0] >> 4) != 4 || umint(pQuoted[0] & 0xF) * 4 < gc_MinIPv4HeaderSize)
			return false;

		return fg_Read32(pQuoted + 12) == _Destination && fp_GuestMayReach(fg_Read32(pQuoted + 16));
	}

	bool CIsolatedNetworkFilter::fsp_IsExpired(CHostConnection const &_Connection, fp64 _Now)
	{
		return _Connection.m_bClosed && _Now - _Connection.m_ClosedTime > mcp_ClosedConnectionSeconds;
	}

	// A reset or one FIN from each side marks the tracked connection closed. The entry can still admit matching guest replies for up to
	// mcp_ClosedConnectionSeconds to allow final ACKs and retransmissions.
	void CIsolatedNetworkFilter::fsp_UpdateHostConnection(CHostConnection &o_Connection, uint8 _TCPFlags, bool _bFromHost, fp64 _Now)
	{
		o_Connection.m_LastActive = _Now;
		if (o_Connection.m_bClosed)
			return;

		if ((_TCPFlags & gc_TCPFlagFIN) && _bFromHost)
			o_Connection.m_bHostFinished = true;
		else if (_TCPFlags & gc_TCPFlagFIN)
			o_Connection.m_bGuestFinished = true;

		if ((_TCPFlags & gc_TCPFlagRST) || (o_Connection.m_bHostFinished && o_Connection.m_bGuestFinished))
		{
			o_Connection.m_bClosed = true;
			o_Connection.m_ClosedTime = _Now;
		}
	}

	// An idle connection can still be open. When a new port pair needs space, evict all expired entries. If none have expired, evict the least recently active entry.
	void CIsolatedNetworkFilter::fp_InsertHostConnection(uint32 _Key, fp64 _Now)
	{
		if (auto *pConnection = mp_HostConnections.f_FindEqual(_Key))
		{
			*pConnection = {.m_LastActive = _Now};
			return;
		}

		if (mp_HostConnections.f_GetLen() >= mcp_MaxHostConnections)
		{
			NContainer::TCVector<uint32> Expired;
			uint32 OldestKey = 0;
			fp64 OldestTime = _Now;
			for (auto &Connection : mp_HostConnections)
			{
				uint32 ConnectionKey = mp_HostConnections.fs_GetKey(Connection);
				if (fsp_IsExpired(Connection, _Now))
					Expired.f_Insert(ConnectionKey);

				if (Connection.m_LastActive <= OldestTime)
				{
					OldestTime = Connection.m_LastActive;
					OldestKey = ConnectionKey;
				}
			}

			if (Expired.f_IsEmpty())
				Expired.f_Insert(OldestKey);

			for (auto ExpiredKey : Expired)
				mp_HostConnections.f_Remove(ExpiredKey);
		}

		mp_HostConnections[_Key] = {.m_LastActive = _Now};
	}

	// Pass monotonic seconds as _Now. The filter accepts ARP and IPv4 from the gateway or unrestricted addresses. From other restricted addresses,
	// it accepts ICMP destination-unreachable and time-exceeded messages when the quoted IPv4 source matches the outer destination and
	// the guest may reach the quoted destination. This exception lets local routers report fragmentation-needed errors for path MTU discovery.
	// A gateway TCP connection request reserves its port pair for the guest's replies.
	bool CIsolatedNetworkFilter::f_AllowToGuest(uint8 const *_pFrame, umint _Size, fp64 _Now)
	{
		if (_Size < gc_EthernetHeaderSize)
			return false;

		uint16 EtherType = fg_Read16(_pFrame + 12);
		if (EtherType == gc_EtherTypeARP)
			return true;

		if (EtherType != gc_EtherTypeIPv4)
			return false;

		CIPv4Packet Packet;
		if (!fg_ParseIPv4(_pFrame, _Size, Packet))
			return false;

		if (Packet.m_Source != mp_GatewayAddress)
		{
			if (!fs_IsRestrictedAddress(Packet.m_Source))
				return true;

			return Packet.m_Protocol == gc_ProtocolICMP && Packet.m_pTransport && fp_IsErrorAboutGuestTraffic(Packet.m_pTransport, Packet.m_TransportSize, Packet.m_Destination);
		}

		if (!Packet.m_bHasPorts || Packet.m_Protocol != gc_ProtocolTCP)
			return true;

		uint32 Key = fg_HostConnectionKey(Packet.m_SourcePort, Packet.m_DestinationPort);

		// A new connection on a reused port pair must start without the previous connection’s closed state.
		if ((Packet.m_TCPFlags & (gc_TCPFlagSYN | gc_TCPFlagACK)) == gc_TCPFlagSYN)
		{
			fp_InsertHostConnection(Key, _Now);
			return true;
		}

		if (auto *pConnection = mp_HostConnections.f_FindEqual(Key))
			fsp_UpdateHostConnection(*pConnection, Packet.m_TCPFlags, true, _Now);

		return true;
	}
}
