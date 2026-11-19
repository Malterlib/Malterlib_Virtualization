// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Virtualization_Platform_MacOS.h"
#include "../Malterlib_Virtualization_IsolatedNetworkFilter.h"

#include <Mib/Concurrency/Actor/Timer>
#include <Mib/Concurrency/ActorFunctorWeak>
#include <Mib/Concurrency/LogError>
#include <Mib/Network/AsyncSocket>
#include <Mib/Network/InterfaceAddresses>
#include <Mib/Time/Stopwatch>

#import <vmnet/vmnet.h>

#include <arpa/inet.h>
#include <net/ethernet.h>
#include <sys/socket.h>

// The vmnet network APIs require macOS 26. CIsolatedNetwork::f_Start enforces that requirement.
#pragma clang diagnostic ignored "-Wunguarded-availability-new"

namespace NMib::NVirtualization::NPrivate
{
	using namespace NMib::NStr;
	using namespace NMib::NContainer;
}

#if defined(MAC_OS_VERSION_26_0) && __MAC_OS_X_VERSION_MAX_ALLOWED >= MAC_OS_VERSION_26_0

namespace NMib::NVirtualization::NPrivate
{
	namespace
	{
		CStr fg_FormatIPv4(uint32 _Address)
		{
			return "{}.{}.{}.{}"_f << (_Address >> 24) << ((_Address >> 16) & 0xFF) << ((_Address >> 8) & 0xFF) << (_Address & 0xFF);
		}

		using CHostNetwork = CIsolatedNetworkFilter::CHostNetwork;

		constexpr uint32 gc_SubnetMask = CIsolatedNetworkFilter::mc_SubnetMask;
		constexpr int gc_nPacketsPerBatch = 32;

		// Limit batches per call so the relay can yield between groups of frames. A batch can include any number of reads that discard truncated datagrams.
		constexpr umint gc_nBatchesToGuestPerCall = 4;
		constexpr umint gc_nBatchesFromGuestPerCall = 4;

		constexpr fp64 gc_HostNetworksRefreshSeconds = 2.0;
		constexpr fp64 gc_InterfaceTimeoutSeconds = 10.0;

		// For a file handle attachment, Virtualization.framework expects the receive buffer to be at least twice as large as the send
		// buffer and recommends a ratio of four to one.
		constexpr int gc_GuestSendBufferBytes = 1024 * 1024;
		constexpr int gc_GuestReceiveBufferBytes = 4 * 1024 * 1024;

		uint32 fg_ToHostOrder(NNetwork::CNetAddressIPv4 const &_Address)
		{
			return (uint32(_Address.m_IP[0]) << 24) | (uint32(_Address.m_IP[1]) << 16) | (uint32(_Address.m_IP[2]) << 8) | uint32(_Address.m_IP[3]);
		}

		// Use the host's IPv4 interfaces and point-to-point peers. Including every route could block internet traffic through a VPN that
		// routes all traffic through the tunnel. Interface enumeration errors propagate to the caller.
		TCVector<CHostNetwork> fg_GetHostNetworks()
		{
			TCVector<CHostNetwork> Networks;
			for (auto &Address : NNetwork::fg_GetInterfaceAddressesIPv4())
			{
				Networks.f_Insert(CHostNetwork{.m_Address = fg_ToHostOrder(Address.m_Address), .m_Mask = fg_ToHostOrder(Address.m_Mask)});

				// Include the peer even when it falls outside the interface prefix. The filter also blocks the full prefix, including
				// addresses routed through a tunnel.
				if (Address.m_bPointToPoint)
					Networks.f_Insert(CHostNetwork{.m_Address = fg_ToHostOrder(Address.m_PeerAddress), .m_Mask = 0xFFFFFFFF});
			}

			return Networks;
		}

		struct CInterfaceStart
		{
			uint64 m_MaxPacketSize = 0;
			vmnet_return_t m_Status = VMNET_FAILURE;
		};
	}

	// Only the relay actor accesses the filter, socket and vmnet interface. The socket and vmnet callbacks schedule work on the actor.
	// When an I/O binding is available, the socket's I/O queue is the actor's initial scheduling preference.
	struct CIsolatedNetworkRelay : public NConcurrency::CActor
	{
		struct CStart
		{
			CStr m_Error;                                 // An empty string indicates success.
			NNetwork::CInheritedSocketHandle m_GuestFile; // On success, this handle owns the guest end of the socket pair.
			bool m_bOtherSubnetCanSucceed = false;
		};

		CIsolatedNetworkRelay(uint32 _GatewayAddress);
		~CIsolatedNetworkRelay();

		NConcurrency::TCFuture<CStart> f_Start(CEthernetAddress _GuestMACAddress, NConcurrency::CIoLoopBinding _Binding);

		static constexpr NConcurrency::EPriority mc_Priority = NNetwork::CAsyncSocketActor::mc_Priority;

	protected:
		NConcurrency::TCFuture<void> fp_Destroy() override;

	private:
		NConcurrency::TCFuture<CStart> fp_StartInterface(CEthernetAddress _GuestMACAddress);
		void fp_RelayToGuest();
		void fp_RelayFromGuest();
		void fp_RefreshHostNetworks();
		void fp_ReleaseNetwork();

		CIsolatedNetworkFilter mp_Filter;
		NTime::CStopwatch mp_Clock{true};
		NNetwork::CSocket mp_GuestSocket;                                                     // The machine receives the other end of this socket pair.
		NStorage::TCSharedPointer<NConcurrency::CActorFunctorWeakCoalesced> mp_pRelayToGuest; // The vmnet packet callback on mp_pQueue signals this functor.
		NConcurrency::CActorSubscription mp_HostAddressesSubscription;
		NConcurrency::CActorSubscription mp_RefreshTimerSubscription;
		TCVector<uint8> mp_ToGuestBuffer;
		TCVector<uint8> mp_FromGuestBuffer;
		dispatch_queue_t mp_pQueue = nullptr;
		vmnet_network_ref mp_pNetwork = nullptr;
		interface_ref mp_pInterface = nullptr;
		umint mp_MaxPacketSize = 1514;
		uint32 mp_GatewayAddress;
		bool mp_bEventCallbackSet = false;
		bool mp_bStopping = false;
		bool mp_bToGuestFailed = false;
		bool mp_bFromGuestFailed = false;
	};

	CIsolatedNetworkRelay::CIsolatedNetworkRelay(uint32 _GatewayAddress)
		: mp_Filter(_GatewayAddress)
		, mp_GatewayAddress(_GatewayAddress)
	{
		mp_pQueue = dispatch_queue_create("com.malterlib.virtualization.network", DISPATCH_QUEUE_SERIAL);
	}

	CIsolatedNetworkRelay::~CIsolatedNetworkRelay()
	{
		fp_ReleaseNetwork();
	}

	struct CIsolatedNetwork::CInternal
	{
		NConcurrency::TCActor<CIsolatedNetworkRelay> m_Relay;
		TCVector<NConcurrency::TCPromise<void>> m_StartFinishedWaiters; // Destruction waits for startup to finish cleaning up unsuccessful attempts.
		bool m_bStarted = false;
		bool m_bStarting = false;
	};

	// Call after any vmnet interface stop attempt has completed or timed out.
	void CIsolatedNetworkRelay::fp_ReleaseNetwork()
	{
		if (mp_pNetwork)
		{
			CFRelease(mp_pNetwork);
			mp_pNetwork = nullptr;
		}
	}

	// Drop frames if the guest socket is full. At the batch limit, schedule another read because queued packets may not trigger a new vmnet notification.
	void CIsolatedNetworkRelay::fp_RelayToGuest()
	{
		if (mp_bStopping || !mp_pInterface)
			return;

		iovec IOVectors[gc_nPacketsPerBatch];
		vmpktdesc Packets[gc_nPacketsPerBatch];

		for (umint iBatch = 0; iBatch < gc_nBatchesToGuestPerCall; ++iBatch)
		{
			for (int iPacket = 0; iPacket < gc_nPacketsPerBatch; ++iPacket)
			{
				IOVectors[iPacket].iov_base = mp_ToGuestBuffer.f_GetArray() + umint(iPacket) * mp_MaxPacketSize;
				IOVectors[iPacket].iov_len = mp_MaxPacketSize;
				Packets[iPacket].vm_pkt_size = mp_MaxPacketSize;
				Packets[iPacket].vm_pkt_iov = &IOVectors[iPacket];
				Packets[iPacket].vm_pkt_iovcnt = 1;
				Packets[iPacket].vm_flags = 0;
			}

			int nPackets = gc_nPacketsPerBatch;
			vmnet_return_t Status = vmnet_read(mp_pInterface, Packets, &nPackets);
			if (Status != VMNET_SUCCESS)
			{
				DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to read from an isolated network: vmnet status {}", int(Status));
				return;
			}

			fp64 Now = mp_Clock.f_GetTime();
			for (int iPacket = 0; iPacket < nPackets; ++iPacket)
			{
				void const *pFrame = IOVectors[iPacket].iov_base;
				umint FrameSize = Packets[iPacket].vm_pkt_size;
				if (!mp_Filter.f_AllowToGuest((uint8 const *)pFrame, FrameSize, Now) || mp_bToGuestFailed)
					continue;

				try
				{
					mp_GuestSocket.f_SendDatagram(pFrame, FrameSize);
				}
				catch ([[maybe_unused]] NException::CException const &_Exception)
				{
					DMibLogWithCategory(Malterlib/Virtualization, Info, "Stopped sending frames to the guest on the isolated network: {}", _Exception);
					mp_bToGuestFailed = true;
				}
			}

			if (nPackets < gc_nPacketsPerBatch)
				return;
		}

		mp_pRelayToGuest->f_CallDiscard();
	}

	// Drop frames that vmnet cannot accept. After the last full batch, schedule another read. The socket may not signal readiness again
	// until a read finds the queue empty.
	void CIsolatedNetworkRelay::fp_RelayFromGuest()
	{
		if (mp_bStopping || mp_bFromGuestFailed || !mp_pInterface)
			return;

		iovec IOVectors[gc_nPacketsPerBatch];
		vmpktdesc Packets[gc_nPacketsPerBatch];

		bool bDrained = false;
		for (umint iBatch = 0; iBatch < gc_nBatchesFromGuestPerCall && !bDrained; ++iBatch)
		{
			int nPackets = 0;
			while (nPackets < gc_nPacketsPerBatch)
			{
				uint8 *pFrame = mp_FromGuestBuffer.f_GetArray() + umint(nPackets) * mp_MaxPacketSize;

				NNetwork::CDatagramReceiveResult Received;
				try
				{
					Received = mp_GuestSocket.f_ReceiveDatagram(pFrame, mp_MaxPacketSize);
				}
				catch ([[maybe_unused]] NException::CException const &_Exception)
				{
					DMibLogWithCategory(Malterlib/Virtualization, Info, "Stopped receiving frames from the guest on the isolated network: {}", _Exception);
					mp_bFromGuestFailed = true;
					bDrained = true;
					break;
				}

				if (!Received.m_bReceived)
				{
					bDrained = true;
					break;
				}

				// A truncated datagram would deliver only part of an Ethernet frame.
				if (Received.m_bTruncated)
					continue;

				IOVectors[nPackets].iov_base = pFrame;
				IOVectors[nPackets].iov_len = Received.m_nBytes;
				Packets[nPackets] = {Received.m_nBytes, &IOVectors[nPackets], 1, 0};
				++nPackets;
			}

			// A public subnet the host just joined can remain reachable until an address notification or the timer prompts a refresh.
			int nAllowed = 0;
			fp64 Now = mp_Clock.f_GetTime();
			for (int iPacket = 0; iPacket < nPackets; ++iPacket)
			{
				if (mp_Filter.f_AllowFromGuest((uint8 const *)IOVectors[iPacket].iov_base, Packets[iPacket].vm_pkt_size, Now))
					Packets[nAllowed++] = Packets[iPacket];
			}

			if (nAllowed)
				vmnet_write(mp_pInterface, Packets, &nAllowed);
		}

		if (bDrained)
			return;

		DMibLogWarningOrDiscardResult
			(
				fg_ThisActor(this).f_Bind<&CIsolatedNetworkRelay::fp_RelayFromGuest>()
				, "Malterlib/Virtualization"
				, "Failed to resume forwarding frames from the guest to the isolated network"
			)
		;
	}

	// If enumeration fails, discard the previous list. Until a refresh succeeds, the filter allows only permitted gateway traffic and
	// DHCP broadcasts from the guest over IPv4.
	void CIsolatedNetworkRelay::fp_RefreshHostNetworks()
	{
		if (mp_bStopping)
			return;

		try
		{
			mp_Filter.f_SetHostNetworks(fg_GetHostNetworks());
		}
		catch ([[maybe_unused]] NException::CException const &_Exception)
		{
			DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to refresh the list of host networks for the packet filter: {}", _Exception);
			mp_Filter.f_SetHostNetworksUnknown();
		}
	}

	// A subnet conflict can prevent vmnet from creating the network or starting the interface. Retry those failures on another subnet. A
	// timeout ends the search because vmnet itself may be unresponsive.
	auto CIsolatedNetworkRelay::fp_StartInterface(CEthernetAddress _GuestMACAddress) -> NConcurrency::TCFuture<CStart>
	{
		CStart Result;

		vmnet_return_t Status = VMNET_SUCCESS;
		vmnet_network_configuration_ref pConfiguration = vmnet_network_configuration_create(VMNET_SHARED_MODE, &Status);
		if (!pConfiguration)
		{
			Result.m_Error = "Failed to create a network configuration: vmnet status {}"_f << int(Status);
			co_return fg_Move(Result);
		}

		auto ReleaseConfiguration = g_OnScopeExit / [pConfiguration]
			{
				CFRelease(pConfiguration);
			}
		;

		// vmnet selects the subnet from the gateway address. Reserve the next address for the guest so the host knows it before DHCP runs.
		in_addr Subnet = {htonl(mp_GatewayAddress)};
		in_addr Mask = {htonl(gc_SubnetMask)};
		in_addr GuestAddress = {htonl(mp_GatewayAddress + 1)};
		ether_addr_t GuestMACAddress;
		memcpy(GuestMACAddress.octet, _GuestMACAddress.m_Octets, sizeof(GuestMACAddress.octet));

		Status = vmnet_network_configuration_set_ipv4_subnet(pConfiguration, &Subnet, &Mask);
		if (Status != VMNET_SUCCESS)
		{
			Result.m_Error = "Failed to set the subnet: vmnet status {}"_f << int(Status);
			co_return fg_Move(Result);
		}

		Status = vmnet_network_configuration_add_dhcp_reservation(pConfiguration, &GuestMACAddress, &GuestAddress);
		if (Status != VMNET_SUCCESS)
		{
			Result.m_Error = "Failed to reserve the guest address: vmnet status {}"_f << int(Status);
			co_return fg_Move(Result);
		}

		// The filter drops IPv6, so the guest has no use for NAT66 or router advertisements.
		vmnet_network_configuration_disable_nat66(pConfiguration);
		vmnet_network_configuration_disable_router_advertisement(pConfiguration);

		mp_pNetwork = vmnet_network_create(pConfiguration, &Status);
		if (!mp_pNetwork)
		{
			Result.m_bOtherSubnetCanSucceed = true;
			Result.m_Error = "Failed to create the network: vmnet status {}"_f << int(Status);
			co_return fg_Move(Result);
		}

		// The DHCP reservation uses the MAC address selected for the guest device. Isolate the interface without asking vmnet to allocate an address.
		xpc_object_t pInterfaceDescription = xpc_dictionary_create(nullptr, nullptr, 0);
		xpc_dictionary_set_bool(pInterfaceDescription, vmnet_allocate_mac_address_key, false);
		xpc_dictionary_set_bool(pInterfaceDescription, vmnet_enable_isolation_key, true);

		NConcurrency::TCPromiseFuturePair<CInterfaceStart> InterfaceStarted;
		{
			TCBlockCapture<NConcurrency::TCPromise<CInterfaceStart>> Promise(InterfaceStarted.m_Promise);
			mp_pInterface = vmnet_interface_start_with_network
				(
					mp_pNetwork
					, pInterfaceDescription
					, mp_pQueue
					, ^(vmnet_return_t _Status, xpc_object_t _pParameters)
					{
						fg_SystemThreadInit();

						CInterfaceStart Start;
						Start.m_Status = _Status;
						if (_pParameters)
							Start.m_MaxPacketSize = xpc_dictionary_get_uint64(_pParameters, vmnet_max_packet_size_key);

						Promise.m_Value.f_SetResult(Start);
					}
				)
			;
		}

		if (!mp_pInterface)
		{
			Result.m_bOtherSubnetCanSucceed = true;
			Result.m_Error = "Failed to start the network interface";
			co_return fg_Move(Result);
		}

		auto InterfaceStart = co_await fg_Move(InterfaceStarted.m_Future).f_Timeout(gc_InterfaceTimeoutSeconds, "Timed out starting the network interface").f_Wrap();
		if (!InterfaceStart)
		{
			Result.m_Error = InterfaceStart.f_GetExceptionStr();
			co_return fg_Move(Result);
		}

		if (InterfaceStart->m_Status != VMNET_SUCCESS)
		{
			mp_pInterface = nullptr;
			Result.m_bOtherSubnetCanSucceed = true;
			Result.m_Error = "Failed to start the network interface: vmnet status {}"_f << int(InterfaceStart->m_Status);
			co_return fg_Move(Result);
		}

		if (InterfaceStart->m_MaxPacketSize)
			mp_MaxPacketSize = InterfaceStart->m_MaxPacketSize;

		co_return fg_Move(Result);
	}

	// The caller must destroy the relay even if startup fails partway through.
	auto CIsolatedNetworkRelay::f_Start(CEthernetAddress _GuestMACAddress, NConcurrency::CIoLoopBinding _Binding) -> NConcurrency::TCFuture<CStart>
	{
		CStart Result = co_await fp_StartInterface(_GuestMACAddress);
		if (!Result.m_Error.f_IsEmpty())
			co_return fg_Move(Result);

		mp_ToGuestBuffer.f_SetLen(gc_nPacketsPerBatch * mp_MaxPacketSize);
		mp_FromGuestBuffer.f_SetLen(gc_nPacketsPerBatch * mp_MaxPacketSize);

		NNetwork::CInheritedSocketHandle RelayFile;
		{
			int Files[2];
			if (!fg_CreateSocketPair(AF_UNIX, SOCK_DGRAM, Files))
			{
				Result.m_Error = "Failed to create the guest socket pair: {}"_f << strerror(errno);
				co_return fg_Move(Result);
			}

			RelayFile = NNetwork::CInheritedSocketHandle((void *)umint(Files[0]));
			Result.m_GuestFile = NNetwork::CInheritedSocketHandle((void *)umint(Files[1]));

			for (int File : Files)
			{
				if
				(
					setsockopt(File, SOL_SOCKET, SO_SNDBUF, &gc_GuestSendBufferBytes, sizeof(gc_GuestSendBufferBytes)) != 0
					|| setsockopt(File, SOL_SOCKET, SO_RCVBUF, &gc_GuestReceiveBufferBytes, sizeof(gc_GuestReceiveBufferBytes)) != 0
				)
				{
					Result.m_Error = "Failed to configure the guest socket pair: {}"_f << strerror(errno);
					co_return fg_Move(Result);
				}
			}
		}

		// Subscribe before enumeration so address changes during enumeration trigger a refresh.
		auto HostAddressesSubscription = co_await NNetwork::fg_SubscribeInterfaceAddressChangesIPv4
			(
				NConcurrency::g_ActorFunctorCoalesced / [this]() -> NConcurrency::TCFuture<void>
				{
					fp_RefreshHostNetworks();
					co_return {};
				}
			)
			.f_Wrap()
		;
		if (!HostAddressesSubscription)
		{
			Result.m_Error = HostAddressesSubscription.f_GetExceptionStr();
			co_return fg_Move(Result);
		}

		mp_HostAddressesSubscription = fg_Move(*HostAddressesSubscription);

		try
		{
			mp_Filter.f_SetHostNetworks(fg_GetHostNetworks());
		}
		catch (NException::CException const &_Exception)
		{
			Result.m_Error = "Failed to list the host networks: {}"_f << _Exception;
		}

		if (!Result.m_Error.f_IsEmpty())
			co_return fg_Move(Result);

		// Refresh periodically in case a full routing socket dropped an address change notification.
		mp_RefreshTimerSubscription = co_await NConcurrency::fg_RegisterTimer
			(
				gc_HostNetworksRefreshSeconds
				, [this]() -> NConcurrency::TCFuture<void>
				{
					fp_RefreshHostNetworks();
					co_return {};
				}
			)
		;

		try
		{
			NConcurrency::CIoLoopCreateScope IoLoopScope(_Binding);

			mp_GuestSocket.f_InheritDatagramHandle
				(
					RelayFile.f_Detach()
					, [WeakThis = fg_ThisActor(this).f_Weak()](NNetwork::ENetTCPState _StateAdded)
					{
						if (!(_StateAdded & (NNetwork::ENetTCPState_Read | NNetwork::ENetTCPState_Closed)))
							return;

						auto This = WeakThis.f_Lock();
						if (!This)
							return;

						DMibLogWarningOrDiscardResult
							(
								This.f_Bind<&CIsolatedNetworkRelay::fp_RelayFromGuest>()
								, "Malterlib/Virtualization"
								, "Failed to forward frames from the guest to the isolated network"
							)
						;
					}
				)
			;
		}
		catch (NException::CException const &_Exception)
		{
			Result.m_Error = "Failed to attach the guest socket to the relay: {}"_f << _Exception;
		}

		if (!Result.m_Error.f_IsEmpty())
			co_return fg_Move(Result);

		mp_pRelayToGuest = fg_Construct
			(
				NConcurrency::g_ActorFunctorWeakCoalesced(fg_ThisActor(this)) / [this]() -> NConcurrency::TCFuture<void>
				{
					fp_RelayToGuest();
					co_return {};
				}
			)
		;

		// vmnet may release its callback block on a framework thread after the relay is destroyed.
		TCBlockCapture<NStorage::TCSharedPointer<NConcurrency::CActorFunctorWeakCoalesced>> RelayToGuest(mp_pRelayToGuest);

		vmnet_return_t Status = vmnet_interface_set_event_callback
			(
				mp_pInterface
				, VMNET_INTERFACE_PACKETS_AVAILABLE
				, mp_pQueue
				, ^(interface_event_t _Event, xpc_object_t _pEvent)
				{
					fg_SystemThreadInit();

					RelayToGuest.m_Value->f_CallDiscard();
				}
			)
		;

		if (Status != VMNET_SUCCESS)
		{
			Result.m_Error = "Failed to set the packet callback: vmnet status {}"_f << int(Status);
			co_return fg_Move(Result);
		}

		mp_bEventCallbackSet = true;

		co_return fg_Move(Result);
	}

	// Set mp_bStopping before removing the callback so queued relay work cannot touch the interface during shutdown.
	NConcurrency::TCFuture<void> CIsolatedNetworkRelay::fp_Destroy()
	{
		mp_bStopping = true;

		if (mp_bEventCallbackSet)
		{
			vmnet_return_t Status = vmnet_interface_set_event_callback(mp_pInterface, VMNET_INTERFACE_PACKETS_AVAILABLE, nullptr, nullptr);
			if (Status != VMNET_SUCCESS)
				DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to remove the packet callback for the isolated network: vmnet status {}", int(Status));

			mp_bEventCallbackSet = false;
		}

		mp_pRelayToGuest.f_Clear();

		if (mp_HostAddressesSubscription)
		{
			co_await fg_Exchange(mp_HostAddressesSubscription, nullptr)->f_Destroy().f_Wrap()
				> NConcurrency::fg_LogError("Malterlib/Virtualization", "Failed to stop watching for changes to host interface addresses")
			;
		}

		if (mp_RefreshTimerSubscription)
		{
			co_await fg_Exchange(mp_RefreshTimerSubscription, nullptr)->f_Destroy().f_Wrap()
				> NConcurrency::fg_LogError("Malterlib/Virtualization", "Failed to stop the timer that refreshes the list of host networks")
			;
		}

		if (mp_GuestSocket.f_IsValid())
		{
			NConcurrency::TCPromiseFuturePair<void> Closed;
			mp_GuestSocket.f_CloseAsync
				(
					[Promise = fg_Move(Closed.m_Promise)]() mutable
					{
						Promise.f_SetResult();
					}
				)
			;

			co_await fg_Move(Closed.m_Future);
		}

		// vmnet can keep the network and subnet reserved if its interface fails to stop.
		if (mp_pInterface)
		{
			NConcurrency::TCPromiseFuturePair<vmnet_return_t> InterfaceStopped;
			vmnet_return_t Status;
			{
				TCBlockCapture<NConcurrency::TCPromise<vmnet_return_t>> Promise(InterfaceStopped.m_Promise);
				Status = vmnet_stop_interface
					(
						mp_pInterface
						, mp_pQueue
						, ^(vmnet_return_t _Status)
						{
							fg_SystemThreadInit();

							Promise.m_Value.f_SetResult(_Status);
						}
					)
				;
			}

			mp_pInterface = nullptr;

			if (Status != VMNET_SUCCESS)
				DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to stop the isolated network interface: vmnet status {}", int(Status));
			else
			{
				auto StopResult = co_await fg_Move(InterfaceStopped.m_Future).f_Timeout(gc_InterfaceTimeoutSeconds, "Timed out stopping the isolated network interface").f_Wrap();
				if (!StopResult)
					DMibLogWithCategory(Malterlib/Virtualization, Error, "{}", StopResult.f_GetExceptionStr());
				else if (*StopResult != VMNET_SUCCESS)
					DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to stop the isolated network interface: vmnet status {}", int(*StopResult));
			}
		}

		fp_ReleaseNetwork();

		co_return {};
	}

	// Choose a private subnet that does not overlap any host interface network. Return the guest's reserved IPv4 address and the socket
	// for the machine's network attachment.
	auto CIsolatedNetwork::f_Start(CEthernetAddress _GuestMACAddress) -> NConcurrency::TCFuture<CStartResult>
	{
		if (!__builtin_available(macOS 26.0, *))
			co_return DMibErrorInstance("Isolated networks require macOS 26 or later on the host");

		auto &Internal = *mp_pInternal;
		if (Internal.m_bStarted)
			co_return DMibErrorInstance("The isolated network can only be started once");

		Internal.m_bStarted = true;
		Internal.m_bStarting = true;

		auto StartFinished = g_OnScopeExit / [this]
			{
				mp_pInternal->m_bStarting = false;
				auto Waiters = fg_Move(mp_pInternal->m_StartFinishedWaiters);
				for (auto &Waiter : Waiters)
					Waiter.f_SetResult();
			}
		;

		TCVector<CHostNetwork> HostNetworks;
		{
			auto CaptureScope = co_await (NConcurrency::g_CaptureExceptions % "Failed to list the host networks");
			HostNetworks = fg_GetHostNetworks();
		}

		// Other vmnet networks can hold subnets that do not appear in the interface list. Vary the starting point and count only
		// candidates actually tried against the limit.
		constexpr umint c_MaxAttempts = 32;

		TCVector<uint32> GatewayAddresses = CIsolatedNetworkFilter::fs_GetFreeGatewayAddresses(arc4random_uniform(CIsolatedNetworkFilter::mc_nCandidateSubnets), HostNetworks);

		auto &Manager = f_ConcurrencyManager();

		CStr LastError = "Every candidate subnet is used by a host interface";
		umint nAttempts = fg_Min(GatewayAddresses.f_GetLen(), c_MaxAttempts);
		for (umint iAttempt = 0; iAttempt < nAttempts; ++iAttempt)
		{
			uint32 GatewayAddress = GatewayAddresses[iAttempt];

			NConcurrency::CIoLoopBinding Binding = Manager.f_PickIoLoopBinding(CIsolatedNetworkRelay::mc_Priority);
			NConcurrency::TCActor<CIsolatedNetworkRelay> Relay = Manager.f_ConstructActor(fg_Construct<CIsolatedNetworkRelay>(GatewayAddress));
			if (Binding)
				Relay->f_SetInitialQueue(Binding.m_iQueue);

			auto StartResult = co_await Relay(&CIsolatedNetworkRelay::f_Start, _GuestMACAddress, Binding).f_Wrap();

			CStr Error;
			bool bOtherSubnetCanSucceed = false;
			if (!StartResult)
				Error = StartResult.f_GetExceptionStr();
			else if (!StartResult->m_Error.f_IsEmpty())
			{
				Error = StartResult->m_Error;
				bOtherSubnetCanSucceed = StartResult->m_bOtherSubnetCanSucceed;
			}

			if (!Error.f_IsEmpty())
			{
				co_await fg_Move(Relay).f_Destroy().f_Wrap() > NConcurrency::fg_LogError("Malterlib/Virtualization", "Failed to stop the relay for the isolated network");

				LastError = "Subnet {}/24: {}"_f << fg_FormatIPv4(GatewayAddress & gc_SubnetMask) << Error;
				if (bOtherSubnetCanSucceed)
					continue;

				break;
			}

			Internal.m_Relay = fg_Move(Relay);

			CStartResult Result;
			Result.m_GuestFile = fg_Move(StartResult->m_GuestFile);
			Result.m_GuestAddress = fg_FormatIPv4(GatewayAddress + 1);

			co_return fg_Move(Result);
		}

		co_return DMibErrorInstance("Failed to create an isolated network: {}"_f << LastError);
	}

	NConcurrency::TCFuture<void> CIsolatedNetwork::fp_Destroy()
	{
		auto &Internal = *mp_pInternal;

		if (Internal.m_bStarting)
		{
			NConcurrency::TCPromiseFuturePair<void> StartFinished;
			Internal.m_StartFinishedWaiters.f_Insert(fg_Move(StartFinished.m_Promise));
			co_await fg_Move(StartFinished.m_Future);
		}

		if (Internal.m_Relay)
			co_await fg_Move(Internal.m_Relay).f_Destroy().f_Wrap() > NConcurrency::fg_LogError("Malterlib/Virtualization", "Failed to stop the relay for the isolated network");

		co_return {};
	}
}

#else

namespace NMib::NVirtualization::NPrivate
{
	struct CIsolatedNetwork::CInternal
	{
	};

	auto CIsolatedNetwork::f_Start(CEthernetAddress _GuestMACAddress) -> NConcurrency::TCFuture<CStartResult>
	{
		co_return DMibErrorInstance("Isolated networks require a build with the macOS 26 SDK or later");
	}

	NConcurrency::TCFuture<void> CIsolatedNetwork::fp_Destroy()
	{
		co_return {};
	}
}

#endif

namespace NMib::NVirtualization::NPrivate
{
	CIsolatedNetwork::CIsolatedNetwork()
		: mp_pInternal(fg_Construct())
	{
	}

	CIsolatedNetwork::~CIsolatedNetwork() = default;
}
