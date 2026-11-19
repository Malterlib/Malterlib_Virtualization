// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#pragma once

#include "Malterlib_Virtualization_Platform_MacOS.h"

namespace NMib::NVirtualization::NPrivate
{
	template <typename t_CType>
	TCBlockCapture<t_CType>::TCBlockCapture(t_CType const &_Value)
		: m_Value(_Value)
	{
	}

#ifndef DMibConfig_PThreadIntrospection
	// Framework threads can copy or destroy a block capture, including on XPC reply threads.
	// Without pthread introspection, initialize the thread before copying or destroying the captured Malterlib value.
	template <typename t_CType>
	TCBlockCapture<t_CType>::TCBlockCapture(TCBlockCapture const &_Other)
		: m_Value((fg_SystemThreadInit(), _Other.m_Value))
	{
	}

	template <typename t_CType>
	TCBlockCapture<t_CType>::~TCBlockCapture()
	{
		fg_SystemThreadInit();
	}
#endif
}
