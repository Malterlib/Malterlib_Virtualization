// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

#include <Mib/Core/Core>
#include <Mib/Concurrency/ConcurrencyManager>
#include <Mib/Function/Function>
#include <Mib/Storage/UniquePointer>

namespace NMib::NNetwork
{
	struct CInheritedSocketHandle;
	struct CSocket;
}

namespace NMib::NVirtualization
{
	enum EVirtualMachineState : uint32
	{
		EVirtualMachineState_Stopped
		, EVirtualMachineState_Starting
		, EVirtualMachineState_Running
		, EVirtualMachineState_Stopping
		, EVirtualMachineState_Failed
	};

	enum EVirtualizationBackend : uint32
	{
		EVirtualizationBackend_Default
		, EVirtualizationBackend_MacOSVirtualization
	};

	enum EVirtualMachineCapability : uint32
	{
		EVirtualMachineCapability_None            = 0
		, EVirtualMachineCapability_SharedFolders = DMibBit(0)
		, EVirtualMachineCapability_MacOSGuests   = DMibBit(1)
		, EVirtualMachineCapability_LinuxGuests   = DMibBit(2)
	};

	struct CMacOSGuestProvisioning
	{
		explicit operator bool () const;

		NStr::CStr m_FullName;
		NStr::CStr m_Username;
		NStr::CStr m_Password;             // AppManager stores this password in plain text in the bundle's Provisioning.json.
		bool m_bAutoLogin = false;
		bool m_bEnableRemoteLogin = false; // Remote Login lets users connect over SSH.
	};

	struct CVirtualMachineDataDisk
	{
		NStr::CStr m_ImagePath;        // Creating a missing raw image requires a filesystem that supports hard links.
		uint64 m_SizeGB = 0;           // Zero selects 64 GiB for a new image. Existing images keep their size.
		NStr::CStr m_DeviceIdentifier; // An identifier requires macOS 12.3 or later on the host and can contain up to 20 ASCII bytes.
	};

	enum EVirtualMachineNetwork : uint32
	{
		EVirtualMachineNetwork_NAT        // The guest uses the host's shared NAT network.
		, EVirtualMachineNetwork_Isolated // Each guest uses a separate NAT network with an IPv4 filter. The host must run macOS 26 or later.
	};

	// The guest connects to virtio port m_Port to reach the Unix socket at m_SocketPath on the host.
	struct CVirtualMachineHostSocketForward
	{
		uint32 m_Port = 0;
		NStr::CStr m_SocketPath;
	};

	struct CVirtualMachineConfig
	{
		NStr::CStr m_BundleDirectory;                                                // The macOS backend reads Disk.img, AuxiliaryStorage, HardwareModel and MachineIdentifier here.
		uint32 m_CPUCount = 0;                                                       // Zero selects four CPUs. Startup raises the count to the bundle minimum if needed.
		uint64 m_MemoryMB = 0;                                                       // Zero selects 4096 MiB. Startup raises the size to the bundle minimum if needed.
		NContainer::TCMap<NStr::CStr, NStr::CStr> m_SharedFolders;                   // Each guest mount tag maps to a host directory that the guest can read and write.
		NContainer::TCVector<CVirtualMachineDataDisk> m_DataDisks;
		NStr::CStr m_MACAddress;                                                     // Use the form aa:bb:cc:dd:ee:ff. An empty string selects a random address.
		EVirtualMachineNetwork m_Network = EVirtualMachineNetwork_NAT;
		NContainer::TCVector<CVirtualMachineHostSocketForward> m_HostSocketForwards; // Each forward must have a unique virtio port.
		uint32 m_MaxHostSocketForwardConnections = 0;                                // All ports share this limit. Zero selects 256 connections.
		bool m_bGraphics = false;                                                    // Graphics also enable a keyboard and a pointing device.
		CMacOSGuestProvisioning m_Provisioning;                                      // A nonempty username requests first-boot provisioning and enables graphics.
	};

	struct CVirtualMachineActor : public NConcurrency::CActor
	{
		virtual NConcurrency::TCFuture<void> f_Start() = 0;
		virtual NConcurrency::TCFuture<void> f_Stop() = 0;
		virtual NConcurrency::TCFuture<bool> f_WaitForStop(fp64 _TimeoutSeconds) = 0;
		virtual NConcurrency::TCFuture<void> f_ForceStop() = 0;
		virtual NConcurrency::TCFuture<EVirtualMachineState> f_GetState() = 0;
		virtual NConcurrency::TCFuture<EVirtualMachineCapability> f_GetCapabilities() = 0;
		virtual NConcurrency::TCFuture<NStr::CStr> f_GetGuestAddress() = 0;
	};

	struct CGuestHostSocketForwarder : public NConcurrency::CActor
	{
		CGuestHostSocketForwarder(NStr::CStr const &_SocketPath, uint32 _HostPort);
		~CGuestHostSocketForwarder();

		static auto fs_Start(NStr::CStr const &_SocketPath, uint32 _HostPort) -> NConcurrency::TCActor<CGuestHostSocketForwarder>;

	protected:
		NConcurrency::TCFuture<void> fp_Destroy() override;

	private:
		struct CInternal;

		void fp_SetListenSocket(NStorage::TCUniquePointer<NNetwork::CSocket> _pListenSocket);
		void fp_Accept();
		NConcurrency::TCFuture<void> fp_Forward(NConcurrency::TCFuture<NNetwork::CInheritedSocketHandle> _AcceptedConnection);

		NStorage::TCUniquePointer<CInternal> mp_pInternal;
	};

	bool fg_IsVirtualizationBackendAvailable(EVirtualizationBackend _Backend);
	NConcurrency::TCActor<CVirtualMachineActor> fg_CreateVirtualMachine(EVirtualizationBackend _Backend, CVirtualMachineConfig &&_Config);

	bool fg_HasGraphicalSession();

	enum EVirtualMachineWindowFlag : uint32
	{
		EVirtualMachineWindowFlag_None   = 0
		, EVirtualMachineWindowFlag_Host = DMibBit(0) // Closing a window hosted for another process hides the window and leaves the guest running.
	};

	auto fg_RunVirtualMachineWindow
		(
			EVirtualizationBackend _Backend
			, CVirtualMachineConfig &&_Config
			, NStr::CStr const &_Title
			, EVirtualMachineWindowFlag _Flags = EVirtualMachineWindowFlag_None
			, NFunction::TCFunction<void (NStr::CStr const &_GuestAddress)> const &_fOnRunning = {}
		)
		-> NStr::CStr
	;

	struct CMacOSVMImageCreateParams
	{
		NStr::CStr m_BundleDirectory;  // Creation requires HardwareModel, MachineIdentifier, AuxiliaryStorage, Disk.img and ResourceMinimums to be absent.
		NStr::CStr m_RestoreImagePath; // Keep the local IPSW file in place until installation finishes.
		uint32 m_CPUCount = 0;         // Zero selects four CPUs. Installation raises the count to the restore image's minimum if needed.
		uint64 m_MemoryMB = 0;         // Zero selects 8192 MiB. Installation raises the size to the restore image's minimum if needed.
		uint64 m_DiskSizeGB = 0;       // Zero selects a 64 GiB disk.
	};

	NConcurrency::TCFuture<void> fg_CreateMacOSVMImage(CMacOSVMImageCreateParams _Params, NFunction::TCFunction<void (fp64 _Progress)> _fOnProgress = {});
}

#ifndef DMibPNoShortCuts
using namespace NMib::NVirtualization;
#endif
