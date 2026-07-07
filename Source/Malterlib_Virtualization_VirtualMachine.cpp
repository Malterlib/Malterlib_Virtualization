// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Virtualization_VirtualMachine.h"

namespace NMib::NVirtualization
{
#ifdef DPlatformFamily_macOS
	bool fg_IsVirtualizationAvailable_MacOS();
	NConcurrency::TCActor<CVirtualMachineActor> fg_CreateVirtualMachine_MacOS(CVirtualMachineConfig &&_Config);
	NConcurrency::TCFuture<void> fg_CreateMacOSVMImage_MacOS(CMacOSVMImageCreateParams _Params, NFunction::TCFunction<void (fp64 _Progress)> _fOnProgress);
#endif

	namespace
	{
		EVirtualizationBackend fg_ResolveBackend(EVirtualizationBackend _Backend)
		{
			if (_Backend != EVirtualizationBackend_Default)
				return _Backend;

#ifdef DPlatformFamily_macOS
			return EVirtualizationBackend_MacOSVirtualization;
#else
			return EVirtualizationBackend_Default;
#endif
		}
	}

	bool fg_IsVirtualizationBackendAvailable(EVirtualizationBackend _Backend)
	{
		switch (fg_ResolveBackend(_Backend))
		{
		case EVirtualizationBackend_MacOSVirtualization:
#ifdef DPlatformFamily_macOS
			return fg_IsVirtualizationAvailable_MacOS();
#else
			return false;
#endif
		case EVirtualizationBackend_Default: break;
		}

		return false;
	}

	// Call fg_IsVirtualizationBackendAvailable(_Backend) first. Creating an actor does not check the host's support for virtualization.
	NConcurrency::TCActor<CVirtualMachineActor> fg_CreateVirtualMachine(EVirtualizationBackend _Backend, CVirtualMachineConfig &&_Config)
	{
		switch (fg_ResolveBackend(_Backend))
		{
		case EVirtualizationBackend_MacOSVirtualization:
#ifdef DPlatformFamily_macOS
			return fg_CreateVirtualMachine_MacOS(fg_Move(_Config));
#else
			break;
#endif
		case EVirtualizationBackend_Default: break;
		}

		DMibError("No virtualization backend available on this host");
		return nullptr;
	}

	// Keep the IPSW file in place until installation finishes. The installation queue calls _fOnProgress serially with the fraction completed.
	// The callback runs outside the caller's actor and must not throw. An abort can reach the caller while a callback is still running.
	// If installation fails or is cancelled, cleanup tries to remove the recorded files. It ignores files that are already gone.
	// Cleanup also tries to remove the bundle directory if the initial check found no directory.
	// If an immediate start fails to lock auxiliary storage, retry after the installer releases the lock.
	NConcurrency::TCFuture<void> fg_CreateMacOSVMImage(CMacOSVMImageCreateParams _Params, NFunction::TCFunction<void (fp64 _Progress)> _fOnProgress)
	{
#ifdef DPlatformFamily_macOS
		return fg_CreateMacOSVMImage_MacOS(fg_Move(_Params), fg_Move(_fOnProgress));
#else
		NConcurrency::TCPromiseFuturePair<void> Promise;
		Promise.m_Promise.f_SetException(DMibErrorInstance("Creating macOS VM images is only supported on macOS").f_ExceptionPointer());
		return fg_Move(Promise.m_Future);
#endif
	}
}
