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
		NStr::CStr m_Password;             // AppManager also stores this password as plaintext in the image bundle's Provisioning.json.
		bool m_bAutoLogin = false;
		bool m_bEnableRemoteLogin = false; // Enables SSH access to the guest.
	};

	struct CVirtualMachineDataDisk
	{
		NStr::CStr m_ImagePath;        // A missing raw image is created on a filesystem that supports hard links. The image is sparse where supported.
		uint64 m_SizeGB = 0;           // Zero selects the default size for new images. Existing images keep their size.
		NStr::CStr m_DeviceIdentifier; // A guest-visible identifier has at most 20 ASCII bytes and requires macOS 12.3 or later.
	};

	enum EVirtualMachineNetwork : uint32
	{
		EVirtualMachineNetwork_NAT        // The host's shared NAT network allows access to the host, local network and other guests.
		, EVirtualMachineNetwork_Isolated // Requires macOS 26. Allows public IPv4 and limited gateway access for DHCP, DNS and host-initiated TCP.
	};

	// Forwards guest-initiated connections on host virtio port m_Port to the host Unix domain socket at m_SocketPath.
	struct CVirtualMachineHostSocketForward
	{
		uint32 m_Port = 0;
		NStr::CStr m_SocketPath;
	};

	struct CVirtualMachineConfig
	{
		NStr::CStr m_BundleDirectory;                                                // Contains Disk.img and, for macOS guests, AuxiliaryStorage, HardwareModel and MachineIdentifier.
		uint32 m_CPUCount = 0;                                                       // Zero selects the backend default.
		uint64 m_MemoryMB = 0;                                                       // Zero selects the backend default.
		NContainer::TCMap<NStr::CStr, NStr::CStr> m_SharedFolders;                   // Maps guest mount tags to host paths shared with read and write access.
		NContainer::TCVector<CVirtualMachineDataDisk> m_DataDisks;
		NStr::CStr m_MACAddress;                                                     // Use the form aa:bb:cc:dd:ee:ff. An empty string selects a random address.
		EVirtualMachineNetwork m_Network = EVirtualMachineNetwork_NAT;
		NContainer::TCVector<CVirtualMachineHostSocketForward> m_HostSocketForwards; // Each forward must have a unique virtio port.
		uint32 m_MaxHostSocketForwardConnections = 0;                                // The limit applies across all forwards. Zero selects the backend default.
		bool m_bGraphics = false;                                                    // Also attaches a keyboard and pointing device.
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
		NStr::CStr m_BundleDirectory;  // Image creation preserves existing bundle files.
		NStr::CStr m_RestoreImagePath; // The path must name a macOS IPSW restore image.
		uint32 m_CPUCount = 0;         // Zero selects the default.
		uint64 m_MemoryMB = 0;         // Zero selects the default.
		uint64 m_DiskSizeGB = 0;       // Zero selects the default.
	};

	NConcurrency::TCFuture<void> fg_CreateMacOSVMImage(CMacOSVMImageCreateParams _Params, NFunction::TCFunction<void (fp64 _Progress)> _fOnProgress = {});
}

#ifndef DMibPNoShortCuts
using namespace NMib::NVirtualization;
#endif
