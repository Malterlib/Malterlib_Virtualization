// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

#include "../Malterlib_Virtualization_VirtualMachine.h"

#include <Mib/Network/Socket>

#import <Foundation/Foundation.h>
#import <Virtualization/Virtualization.h>

@interface MalterlibHostSocketForwardListener : NSObject <VZVirtioSocketListenerDelegate>

- (void)attachToSocketDevice: (VZVirtioSocketDevice *)_pDevice;

@end

namespace NMib::NVirtualization::NPrivate
{
	struct CHostSocketForwards
	{
		MalterlibHostSocketForwardListener *m_pListener = nullptr; // Attach the listener to the socket device before starting the machine.
		NConcurrency::TCActor<NConcurrency::CActor> m_Actor;       // Destruction closes existing forwards. The listener refuses new connections once its weak actor reference cannot lock.
	};

	struct CEthernetAddress
	{
		uint8 m_Octets[6] = {};
	};

	struct CIsolatedNetwork : public NConcurrency::CActor
	{
		struct CStartResult
		{
			NNetwork::CInheritedSocketHandle m_GuestFile; // The machine uses this end of the socket pair for its network attachment.
			NStr::CStr m_GuestAddress;
		};

		CIsolatedNetwork();
		~CIsolatedNetwork();

		NConcurrency::TCFuture<CStartResult> f_Start(CEthernetAddress _GuestMACAddress);

	protected:
		NConcurrency::TCFuture<void> fp_Destroy() override;

	private:
		struct CInternal;

		NStorage::TCUniquePointer<CInternal> mp_pInternal;
	};

	auto fg_CreateHostSocketForwards(NContainer::TCMap<uint32, NStr::CStr> &&_Forwards, uint32 _MaxConnections) -> CHostSocketForwards;
	bool fg_CreateSocketPair(int _Domain, int _Type, int (&o_Files)[2]);

	template <typename t_CType>
	struct TCBlockCapture
	{
		TCBlockCapture(t_CType const &_Value);
#ifndef DMibConfig_PThreadIntrospection
		TCBlockCapture(TCBlockCapture const &_Other);
		~TCBlockCapture();
#endif

		t_CType m_Value;
	};
}

#include "Malterlib_Virtualization_Platform_MacOS.hpp"
