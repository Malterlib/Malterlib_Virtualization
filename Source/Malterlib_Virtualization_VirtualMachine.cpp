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

	// Check fg_IsVirtualizationBackendAvailable(_Backend) first. Backends assume their platform APIs are available.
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

	// Requires the macOS backend on Apple silicon. The installation queue serializes _fOnProgress calls with sampled progress fractions.
	// The callback runs outside the caller's actor and must not throw. The last call returns before any result except an abort.
	// On failure or abort before installation completes, cleanup tries to remove the recorded files and the bundle directory if it was
	// absent at the initial existence check.
	// Cleanup logs removal failures. Virtualization.framework can hold the auxiliary storage lock for a few seconds after installation,
	// so retry a start that fails to lock auxiliary storage.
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
