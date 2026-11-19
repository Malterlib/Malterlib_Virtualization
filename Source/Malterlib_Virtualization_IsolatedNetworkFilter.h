// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

#include <Mib/Core/Core>
#include <Mib/Container/Map>
#include <Mib/Container/Vector>

namespace NMib::NVirtualization::NPrivate
{
	struct CIsolatedNetworkFilter
	{
		struct CHostNetwork
		{
			uint32 m_Address;
			uint32 m_Mask;
		};

		CIsolatedNetworkFilter(uint32 _GatewayAddress);

		bool f_AllowFromGuest(uint8 const *_pFrame, umint _Size, fp64 _Now);
		bool f_AllowToGuest(uint8 const *_pFrame, umint _Size, fp64 _Now);
		void f_SetHostNetworks(NContainer::TCVector<CHostNetwork> &&_Networks);
		void f_SetHostNetworksUnknown();

		static bool fs_IsRestrictedAddress(uint32 _Address);
		static bool fs_IsSubnetUsedByHost(uint32 _Address, uint32 _SubnetMask, NContainer::TCVector<CHostNetwork> const &_HostNetworks);
		static NContainer::TCVector<uint32> fs_GetFreeGatewayAddresses(uint32 _FirstCandidate, NContainer::TCVector<CHostNetwork> const &_HostNetworks);

		static constexpr uint32 mc_SubnetMask = 0xFFFFFF00;
		static constexpr uint32 mc_nCandidateSubnets = 127; // Guest subnets range from 192.168.128.0/24 through 192.168.254.0/24.

	private:
		struct CHostConnection
		{
			fp64 m_LastActive = 0.0; // The filter measures activity in monotonic seconds.
			fp64 m_ClosedTime = 0.0; // The time in monotonic seconds when the filter sees a reset or has seen a FIN from each side.
			bool m_bHostFinished = false;
			bool m_bGuestFinished = false;
			bool m_bClosed = false;
		};

		bool fp_GuestMayReach(uint32 _Address) const;
		bool fp_IsErrorAboutGuestTraffic(uint8 const *_pICMP, umint _Size, uint32 _Destination) const;
		void fp_InsertHostConnection(uint32 _Key, fp64 _Now);

		static bool fsp_IsExpired(CHostConnection const &_Connection, fp64 _Now);
		static void fsp_UpdateHostConnection(CHostConnection &o_Connection, uint8 _TCPFlags, bool _bFromHost, fp64 _Now);

		static constexpr fp64 mcp_ClosedConnectionSeconds = 120.0;
		static constexpr umint mcp_MaxHostConnections = 1024;

		NContainer::TCMap<uint32, CHostConnection> mp_HostConnections; // Each key stores the host port in the high 16 bits and the guest port in the low 16 bits.
		NContainer::TCVector<CHostNetwork> mp_HostNetworks;
		uint32 mp_GatewayAddress;
		bool mp_bHostNetworksKnown = false;
	};
}
