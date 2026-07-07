// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

#include <Mib/Core/Core>
#include <Mib/Concurrency/ConcurrencyManager>
#include <Mib/Function/Function>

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

	struct CVirtualMachineConfig
	{
		NStr::CStr m_BundleDirectory;                              // Holds Disk.img, and for macOS guests AuxiliaryStorage, HardwareModel and MachineIdentifier
		uint32 m_CPUCount = 0;                                     // 0 selects the backend default
		uint64 m_MemoryMB = 0;                                     // 0 selects the backend default
		NContainer::TCMap<NStr::CStr, NStr::CStr> m_SharedFolders; // Tag to host path, shared read/write
	};

	struct CVirtualMachineActor : public NConcurrency::CActor
	{
		virtual NConcurrency::TCFuture<void> f_Start() = 0;
		virtual NConcurrency::TCFuture<void> f_Stop() = 0;
		virtual NConcurrency::TCFuture<void> f_ForceStop() = 0;
		virtual NConcurrency::TCFuture<EVirtualMachineState> f_GetState() = 0;
		virtual NConcurrency::TCFuture<EVirtualMachineCapability> f_GetCapabilities() = 0;
	};

	bool fg_IsVirtualizationBackendAvailable(EVirtualizationBackend _Backend);
	NConcurrency::TCActor<CVirtualMachineActor> fg_CreateVirtualMachine(EVirtualizationBackend _Backend, CVirtualMachineConfig &&_Config);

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
