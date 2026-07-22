// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Virtualization_VirtualMachine.h"

namespace NMib::NVirtualization
{
#ifdef DPlatformFamily_macOS
	bool fg_IsVirtualizationAvailable_MacOS();
	NConcurrency::TCActor<CVirtualMachineActor> fg_CreateVirtualMachine_MacOS(CVirtualMachineConfig &&_Config);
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
}
