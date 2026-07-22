// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "../Malterlib_Virtualization_VirtualMachine.h"

#include <Mib/Concurrency/LogError>

#import <Foundation/Foundation.h>
#import <Virtualization/Virtualization.h>

// Callers of fg_CreateVirtualMachine check for macOS 12
#pragma clang diagnostic ignored "-Wunguarded-availability-new"

// The SDK declares macOS guest types only when targeting Apple silicon.
#if defined(__arm64__)

namespace NMib::NVirtualization
{
	using namespace NMib::NStr;
	using namespace NMib::NContainer;
	using namespace NMib::NConcurrency;

	namespace
	{
		NSString *fg_ToNSString(NStr::CStr const &_String)
		{
			return [[NSString alloc] initWithBytes: _String.f_GetStr() length: _String.f_GetLen() encoding: NSUTF8StringEncoding];
		}

		NStr::CStr fg_FromNSString(NSString *_pString)
		{
			if (!_pString)
				return {};
			return NStr::CStr([_pString UTF8String]);
		}

		// Pass a nonempty path that converts to an NSString.
		NSURL *fg_ToFileURL(NStr::CStr const &_Path)
		{
			return [NSURL fileURLWithPath: fg_ToNSString(_Path)];
		}

		NSError *fg_CreateError(NStr::CStr const &_Description)
		{
			return [NSError errorWithDomain: @"com.malterlib.virtualization" code: 0 userInfo: @{NSLocalizedDescriptionKey : fg_ToNSString(fg_CleanUTF8(_Description))}];
		}

		// Check the conversion before passing strings or file URLs to Foundation. Invalid UTF-8 produces nil, which can raise an
		// Objective-C exception in the receiving API. An empty result means success.
		NStr::CStr fg_CheckConvertible(NStr::CStr const &_String, ch8 const *_pDescription)
		{
			if (fg_ToNSString(_String))
				return {};

			return "{} '{}' is not valid UTF-8"_f << _pDescription << fg_CleanUTF8(_String);
		}

		bool fg_CheckConvertible(NStr::CStr const &_String, ch8 const *_pDescription, NSError **o_pError)
		{
			NStr::CStr Error = fg_CheckConvertible(_String, _pDescription);
			if (Error.f_IsEmpty())
				return true;

			if (o_pError)
				*o_pError = fg_CreateError(Error);

			return false;
		}

		NSData *fg_ReadBundleFile(NStr::CStr const &_Path, NSError **o_pError)
		{
			NSError *pReadError = nullptr;
			NSData *pData = [NSData dataWithContentsOfURL: fg_ToFileURL(_Path) options: 0 error: &pReadError];
			if (!pData && o_pError)
				*o_pError = fg_CreateError("Failed to read {}: {}"_f << _Path << fg_FromNSString([pReadError localizedDescription]));

			return pData;
		}

		// Block captures can be copied or destroyed on framework threads, including XPC reply threads. Without the pthread
		// introspection hook, the current thread is initialized before the captured Malterlib value is copied or destroyed
		template <typename t_CType>
		struct TCBlockCapture
		{
			TCBlockCapture(t_CType const &_Value);
#	ifndef DMibConfig_PThreadIntrospection
			TCBlockCapture(TCBlockCapture const &_Other);
			~TCBlockCapture();
#	endif

			t_CType m_Value;
		};

		template <typename t_CType>
		TCBlockCapture<t_CType>::TCBlockCapture(t_CType const &_Value)
			: m_Value(_Value)
		{
		}

#	ifndef DMibConfig_PThreadIntrospection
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
#	endif

		VZVirtualMachineConfiguration *fg_CreateConfiguration(CVirtualMachineConfig const &_Config, NSError **o_pError)
		{
			if (_Config.m_BundleDirectory.f_IsEmpty())
			{
				if (o_pError)
					*o_pError = fg_CreateError("No bundle directory is configured");

				return nullptr;
			}

			if (!fg_CheckConvertible(_Config.m_BundleDirectory, "Bundle directory", o_pError))
				return nullptr;

			CStr HardwareModelPath = _Config.m_BundleDirectory / "HardwareModel";
			CStr MachineIdentifierPath = _Config.m_BundleDirectory / "MachineIdentifier";
			CStr AuxiliaryStoragePath = _Config.m_BundleDirectory / "AuxiliaryStorage";
			CStr DiskPath = _Config.m_BundleDirectory / "Disk.img";

			constexpr uint64 c_BytesPerMB = 1024ull * 1024ull;
			uint64 MemoryMB = _Config.m_MemoryMB ? _Config.m_MemoryMB : 4096;
			if (MemoryMB > TCLimitsInt<uint64>::mc_Max / c_BytesPerMB)
			{
				if (o_pError)
					*o_pError = fg_CreateError("The requested memory size of {} MiB is too large"_f << MemoryMB);

				return nullptr;
			}

			VZVirtualMachineConfiguration *pConfiguration = [[VZVirtualMachineConfiguration alloc] init];

			pConfiguration.CPUCount = _Config.m_CPUCount ? _Config.m_CPUCount : 4;
			pConfiguration.memorySize = MemoryMB * c_BytesPerMB;

			{
				NSData *pHardwareModelData = fg_ReadBundleFile(HardwareModelPath, o_pError);
				if (!pHardwareModelData)
					return nullptr;

				NSData *pMachineIdentifierData = fg_ReadBundleFile(MachineIdentifierPath, o_pError);
				if (!pMachineIdentifierData)
					return nullptr;

				VZMacHardwareModel *pHardwareModel = [[VZMacHardwareModel alloc] initWithDataRepresentation: pHardwareModelData];
				if (!pHardwareModel)
				{
					if (o_pError)
						*o_pError = fg_CreateError("{} contains an invalid hardware model"_f << HardwareModelPath);

					return nullptr;
				}

				VZMacMachineIdentifier *pMachineIdentifier = [[VZMacMachineIdentifier alloc] initWithDataRepresentation: pMachineIdentifierData];
				if (!pMachineIdentifier)
				{
					if (o_pError)
						*o_pError = fg_CreateError("{} contains an invalid machine identifier"_f << MachineIdentifierPath);

					return nullptr;
				}

				VZMacAuxiliaryStorage *pAuxiliaryStorage = [[VZMacAuxiliaryStorage alloc] initWithContentsOfURL: fg_ToFileURL(AuxiliaryStoragePath)];

				VZMacPlatformConfiguration *pPlatform = [[VZMacPlatformConfiguration alloc] init];
				pPlatform.hardwareModel = pHardwareModel;
				pPlatform.machineIdentifier = pMachineIdentifier;
				pPlatform.auxiliaryStorage = pAuxiliaryStorage;

				pConfiguration.platform = pPlatform;
				pConfiguration.bootLoader = [[VZMacOSBootLoader alloc] init];
			}

			{
				NSMutableArray *pStorageDevices = [[NSMutableArray alloc] init];

				VZDiskImageStorageDeviceAttachment *pDiskAttachment = [[VZDiskImageStorageDeviceAttachment alloc] initWithURL: fg_ToFileURL(DiskPath) readOnly: false error: o_pError];
				if (!pDiskAttachment)
					return nullptr;

				[pStorageDevices addObject: [[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment: pDiskAttachment]];

				pConfiguration.storageDevices = pStorageDevices;
			}

			{
				VZVirtioNetworkDeviceConfiguration *pNetwork = [[VZVirtioNetworkDeviceConfiguration alloc] init];
				pNetwork.attachment = [[VZNATNetworkDeviceAttachment alloc] init];
				pConfiguration.networkDevices = @[pNetwork];
			}

			{
				NSMutableArray *pDirectorySharingDevices = [[NSMutableArray alloc] init];
				for (auto &SharedFolder : _Config.m_SharedFolders)
				{
					auto &Tag = _Config.m_SharedFolders.fs_GetKey(SharedFolder);

					if (!fg_CheckConvertible(Tag, "Shared folder tag", o_pError) || !fg_CheckConvertible(SharedFolder, "Shared folder host path", o_pError))
						return nullptr;

					// An invalid tag makes initWithTag: throw an Objective-C exception.
					if (![VZVirtioFileSystemDeviceConfiguration validateTag: fg_ToNSString(Tag) error: o_pError])
						return nullptr;

					if (SharedFolder.f_IsEmpty())
					{
						if (o_pError)
							*o_pError = fg_CreateError("Shared folder '{}' has no host path"_f << Tag);

						return nullptr;
					}

					VZSharedDirectory *pDirectory = [[VZSharedDirectory alloc] initWithURL: fg_ToFileURL(SharedFolder) readOnly: false];
					VZSingleDirectoryShare *pShare = [[VZSingleDirectoryShare alloc] initWithDirectory: pDirectory];

					VZVirtioFileSystemDeviceConfiguration *pDevice = [[VZVirtioFileSystemDeviceConfiguration alloc] initWithTag: fg_ToNSString(Tag)];
					pDevice.share = pShare;
					[pDirectorySharingDevices addObject: pDevice];
				}
				pConfiguration.directorySharingDevices = pDirectorySharingDevices;
			}

			return pConfiguration;
		}
	}

	struct CVirtualMachineActor_MacOS : public CVirtualMachineActor
	{
		struct CConfigurationResult
		{
			VZVirtualMachineConfiguration *m_pConfiguration = nullptr;
			NStr::CStr m_Error;
		};

		CVirtualMachineActor_MacOS(CVirtualMachineConfig &&_Config);

		NConcurrency::TCFuture<void> f_Start() override;
		NConcurrency::TCFuture<void> f_Stop() override;
		NConcurrency::TCFuture<void> f_ForceStop() override;
		NConcurrency::TCFuture<EVirtualMachineState> f_GetState() override;
		NConcurrency::TCFuture<EVirtualMachineCapability> f_GetCapabilities() override;

	protected:
		NConcurrency::TCFuture<void> fp_Destroy() override;

	private:
		struct CTransitionWaiters
		{
			NConcurrency::TCFuture<void> f_Wait();
			void f_Release();
			void f_Release(NConcurrency::TCAsyncResult<void> const &_Result);

			TCVector<NConcurrency::TCPromise<void>> m_Promises;
		};

		struct CStopInFlight
		{
			CStopInFlight(CVirtualMachineActor_MacOS &_Actor);
			~CStopInFlight();

			CVirtualMachineActor_MacOS &m_Actor;
		};

		NConcurrency::TCFuture<void> fp_StopGracefully(VZVirtualMachine *_pVirtualMachine, dispatch_queue_t _pQueue);
		NConcurrency::TCFuture<void> fp_StartMachine();
		static VZVirtualMachineState fsp_GetMachineState(VZVirtualMachine *_pVirtualMachine, dispatch_queue_t _pQueue);
		void fp_UpdateStateFromMachine();
		NConcurrency::TCFuture<void> fp_WaitForStartSettled();

		CVirtualMachineConfig mp_Config;
		VZVirtualMachine *mp_pVirtualMachine = nullptr;
		dispatch_queue_t mp_pQueue = nullptr;
		EVirtualMachineState mp_State = EVirtualMachineState_Stopped;
		umint mp_nStopsInFlight = 0;               // Starts wait for pending stops before replacing the machine.
		CTransitionWaiters mp_StartResultWaiters;
		CTransitionWaiters mp_StartSettledWaiters; // Stops wait for startup to finish even if startup fails.
		CTransitionWaiters mp_NoStopsInFlightWaiters;
		CTransitionWaiters mp_ForceStopResultWaiters;
		CTransitionWaiters mp_GracefulStopResultWaiters;
		bool mp_bFrameworkStopPending = false;
		bool mp_bGracefulStopInFlight = false;
	};

	CVirtualMachineActor_MacOS::CVirtualMachineActor_MacOS(CVirtualMachineConfig &&_Config)
		: mp_Config(fg_Move(_Config))
	{
	}

	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::f_Start()
	{
		for (;;)
		{
			fp_UpdateStateFromMachine();

			if (mp_State == EVirtualMachineState_Running)
				co_return {};

			if (mp_State == EVirtualMachineState_Starting)
			{
				co_await mp_StartResultWaiters.f_Wait();
				co_return {};
			}

			if (mp_nStopsInFlight == 0)
				break;

			// Callers that need a specific order must serialize starts and stops. A later stop can join the pending stop and return before
			// this start boots the guest.
			co_await mp_NoStopsInFlightWaiters.f_Wait();
		}

		mp_State = EVirtualMachineState_Starting;

		auto Result = co_await fp_StartMachine().f_Wrap();

		// Notify both groups before yielding so another start cannot overtake the notifications.
		mp_State = Result ? EVirtualMachineState_Running : EVirtualMachineState_Failed;

		mp_StartResultWaiters.f_Release(Result);
		mp_StartSettledWaiters.f_Release();

		if (!Result)
			co_return Result.f_GetException();

		co_return {};
	}

	// Concurrent callers share the result of a graceful stop. Try a forced stop immediately if the guest cannot accept the request or the
	// request fails. Otherwise give the guest about 30 seconds to shut down.
	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::f_Stop()
	{
		co_await fp_WaitForStartSettled();

		fp_UpdateStateFromMachine();

		CStopInFlight StopInFlight(*this);

		if (mp_bGracefulStopInFlight)
		{
			co_await mp_GracefulStopResultWaiters.f_Wait();
			co_return {};
		}

		VZVirtualMachine *pVirtualMachine = mp_pVirtualMachine;
		dispatch_queue_t pQueue = mp_pQueue;

		if (mp_State != EVirtualMachineState_Running || !pVirtualMachine)
		{
			co_await f_ForceStop();
			co_return {};
		}

		mp_bGracefulStopInFlight = true;
		mp_State = EVirtualMachineState_Stopping;

		auto Result = co_await fp_StopGracefully(pVirtualMachine, pQueue).f_Wrap();

		mp_bGracefulStopInFlight = false;
		mp_GracefulStopResultWaiters.f_Release(Result);

		if (!Result)
			co_return Result.f_GetException();

		co_return {};
	}

	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::f_ForceStop()
	{
		co_await fp_WaitForStartSettled();

		CStopInFlight StopInFlight(*this);

		VZVirtualMachine *pVirtualMachine = mp_pVirtualMachine;
		dispatch_queue_t pQueue = mp_pQueue;

		if (!pVirtualMachine)
		{
			mp_State = EVirtualMachineState_Stopped;
			co_return {};
		}

		// Virtualization.framework rejects a second stop while one is pending.
		if (mp_bFrameworkStopPending)
		{
			co_await mp_ForceStopResultWaiters.f_Wait();
			co_return {};
		}

		mp_bFrameworkStopPending = true;
		mp_State = EVirtualMachineState_Stopping;

		NConcurrency::TCPromiseFuturePair<void> StopPromise;

		TCBlockCapture<TCPromise<void>> Promise(StopPromise.m_Promise);
		dispatch_async
			(
				pQueue
				, ^
				{
					fg_SystemThreadInit();

					// Treat the framework's error state as stopped because the guest has already stopped executing.
					VZVirtualMachineState State = pVirtualMachine.state;
					if (State == VZVirtualMachineStateStopped || State == VZVirtualMachineStateError)
					{
						Promise.m_Value.f_SetResult();
						return;
					}

					[
						pVirtualMachine
						stopWithCompletionHandler: ^(NSError *_pStopError)
						{
							fg_SystemThreadInit();

							// The framework can reject the stop request if the guest shut down in the meantime.
							VZVirtualMachineState StoppedState = pVirtualMachine.state;
							if (_pStopError && StoppedState != VZVirtualMachineStateStopped && StoppedState != VZVirtualMachineStateError)
							{
								Promise.m_Value.f_SetException
									(
										DMibErrorInstance("Failed to stop virtual machine: {}"_f << fg_FromNSString([_pStopError localizedDescription])).f_ExceptionPointer()
									)
								;
							}
							else
								Promise.m_Value.f_SetResult();
						}
					];
				}
			)
		;

		auto Result = co_await fg_Move(StopPromise.m_Future).f_Wrap();

		mp_bFrameworkStopPending = false;

		if (Result)
			mp_State = EVirtualMachineState_Stopped;
		else
		{
			// A failed stop can leave the guest running. A subsequent start must not replace a live machine.
			VZVirtualMachineState State = fsp_GetMachineState(pVirtualMachine, pQueue);
			if (State == VZVirtualMachineStateStopped)
				mp_State = EVirtualMachineState_Stopped;
			else if (State == VZVirtualMachineStateError)
				mp_State = EVirtualMachineState_Failed;
			else
				mp_State = EVirtualMachineState_Running;
		}

		mp_ForceStopResultWaiters.f_Release(Result);

		if (!Result)
			co_return Result.f_GetException();

		co_return {};
	}

	NConcurrency::TCFuture<EVirtualMachineState> CVirtualMachineActor_MacOS::f_GetState()
	{
		fp_UpdateStateFromMachine();

		co_return mp_State;
	}

	NConcurrency::TCFuture<EVirtualMachineCapability> CVirtualMachineActor_MacOS::f_GetCapabilities()
	{
		co_return EVirtualMachineCapability_SharedFolders | EVirtualMachineCapability_MacOSGuests;
	}

	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::fp_Destroy()
	{
		co_await f_ForceStop().f_Wrap() > fg_LogError("Malterlib/Virtualization", "Failed to stop the virtual machine during actor destruction");

		mp_pVirtualMachine = nullptr;
		mp_pQueue = nullptr;

		co_return co_await CActor::fp_Destroy();
	}

	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::CTransitionWaiters::f_Wait()
	{
		NConcurrency::TCPromiseFuturePair<void> Waiter;
		m_Promises.f_Insert(fg_Move(Waiter.m_Promise));
		return fg_Move(Waiter.m_Future);
	}

	void CVirtualMachineActor_MacOS::CTransitionWaiters::f_Release()
	{
		auto Promises = fg_Move(m_Promises);
		for (auto &Promise : Promises)
			Promise.f_SetResult();
	}

	void CVirtualMachineActor_MacOS::CTransitionWaiters::f_Release(NConcurrency::TCAsyncResult<void> const &_Result)
	{
		auto Promises = fg_Move(m_Promises);
		for (auto &Promise : Promises)
			Promise.f_SetResult(_Result);
	}

	CVirtualMachineActor_MacOS::CStopInFlight::CStopInFlight(CVirtualMachineActor_MacOS &_Actor)
		: m_Actor(_Actor)
	{
		++m_Actor.mp_nStopsInFlight;
	}

	CVirtualMachineActor_MacOS::CStopInFlight::~CStopInFlight()
	{
		if (--m_Actor.mp_nStopsInFlight == 0)
			m_Actor.mp_NoStopsInFlightWaiters.f_Release();
	}

	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::fp_StopGracefully(VZVirtualMachine *_pVirtualMachine, dispatch_queue_t _pQueue)
	{
		__block bool bCanRequestStop = false;
		__block bool bRequestedStop = false;
		__block CStr RequestError;
		dispatch_sync
			(
				_pQueue
				, ^
				{
					fg_SystemThreadInit();

					// Synchronous dispatch does not inherit the target queue's autorelease policy.
					@autoreleasepool
					{
						bCanRequestStop = [_pVirtualMachine canRequestStop];
						if (bCanRequestStop)
						{
							NSError *pRequestError = nullptr;
							bRequestedStop = [_pVirtualMachine requestStopWithError: &pRequestError];
							if (!bRequestedStop)
								RequestError = fg_FromNSString([pRequestError localizedDescription]);
						}
					}
				}
			)
		;

		if (!bRequestedStop)
		{
			if (bCanRequestStop)
			{
				[[maybe_unused]] CStr Error = fg_Move(RequestError); // The logging lambda cannot capture a __block variable.
				DMibLogWithCategory(Malterlib/Virtualization, Warning, "Forcing the guest to stop because the shutdown request failed: {}", Error);
			}
			else
				DMibLogWithCategory(Malterlib/Virtualization, Warning, "Forcing the guest to stop because it cannot accept a shutdown request");

			co_await f_ForceStop();
			co_return {};
		}

		constexpr fp64 c_ShutdownPollInterval = 0.1;
		constexpr umint c_nShutdownPolls = 300;

		for (umint iPoll = 0; iPoll < c_nShutdownPolls; ++iPoll)
		{
			VZVirtualMachineState State = fsp_GetMachineState(_pVirtualMachine, _pQueue);
			if (State == VZVirtualMachineStateStopped || State == VZVirtualMachineStateError)
			{
				mp_State = EVirtualMachineState_Stopped;
				co_return {};
			}

			co_await NConcurrency::fg_Timeout(c_ShutdownPollInterval);
		}

		co_await f_ForceStop();

		co_return {};
	}

	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::fp_StartMachine()
	{
		// The blocking actor needs its own copy of the configuration because the work can outlive the machine actor.
		CConfigurationResult ConfigurationResult;
		{
			auto BlockingActorCheckout = NConcurrency::fg_BlockingActor();

			ConfigurationResult = co_await
				(
					NConcurrency::g_Dispatch(BlockingActorCheckout) / [Config = mp_Config]() -> CConfigurationResult
					{
						// Blocking actor threads have no autorelease pool.
						@autoreleasepool
						{
							NSError *pError = nullptr;
							VZVirtualMachineConfiguration *pConfiguration = fg_CreateConfiguration(Config, &pError);
							if (!pConfiguration)
								return {.m_Error = "Failed to create virtual machine configuration: {}"_f << fg_FromNSString([pError localizedDescription])};

							if (![pConfiguration validateWithError: &pError])
								return {.m_Error = "Invalid virtual machine configuration: {}"_f << fg_FromNSString([pError localizedDescription])};

							return {.m_pConfiguration = pConfiguration};
						}
					}
				)
			;
		}

		if (!ConfigurationResult.m_pConfiguration)
			co_return DMibErrorInstance(ConfigurationResult.m_Error);

		// Destruction can begin while the blocking actor reads the bundle. Do not boot a guest that would immediately need a forced stop.
		if (f_IsDestroyed())
			co_return DMibErrorInstance("The virtual machine was destroyed while starting");

		VZVirtualMachineConfiguration *pConfiguration = ConfigurationResult.m_pConfiguration;

		mp_pQueue = dispatch_queue_create("com.malterlib.virtualization", DISPATCH_QUEUE_SERIAL);

		NConcurrency::TCPromiseFuturePair<void> StartPromise;

		dispatch_sync
			(
				mp_pQueue
				, ^
				{
					fg_SystemThreadInit();

					// Synchronous dispatch does not inherit the target queue's autorelease policy.
					@autoreleasepool
					{
						mp_pVirtualMachine = [[VZVirtualMachine alloc] initWithConfiguration: pConfiguration queue: mp_pQueue];
					}
				}
			)
		;

		TCBlockCapture<TCPromise<void>> Promise(StartPromise.m_Promise);
		dispatch_async
			(
				mp_pQueue
				, ^
				{
					fg_SystemThreadInit();

					void (^fCompletion)(NSError *_pStartError) = ^(NSError *_pStartError)
						{
							fg_SystemThreadInit();
							if (_pStartError)
							{
								Promise.m_Value.f_SetException
									(
										DMibErrorInstance("Failed to start virtual machine: {}"_f << fg_FromNSString([_pStartError localizedDescription])).f_ExceptionPointer()
									)
								;
							}
							else
								Promise.m_Value.f_SetResult();
						}
					;

					[mp_pVirtualMachine startWithCompletionHandler: fCompletion];
				}
			)
		;

		co_await fg_Move(StartPromise.m_Future);

		co_return {};
	}

	// The machine queue starts operations and handles completions in separate blocks. A synchronous read waits for earlier blocks to
	// return, even if the operations they started are still pending.
	VZVirtualMachineState CVirtualMachineActor_MacOS::fsp_GetMachineState(VZVirtualMachine *_pVirtualMachine, dispatch_queue_t _pQueue)
	{
		__block VZVirtualMachineState State = VZVirtualMachineStateStopped;
		dispatch_sync
			(
				_pQueue
				, ^
				{
					fg_SystemThreadInit();

					State = _pVirtualMachine.state;
				}
			)
		;

		return State;
	}

	// The guest can shut down or Virtualization.framework can stop it with an error without notifying the actor.
	void CVirtualMachineActor_MacOS::fp_UpdateStateFromMachine()
	{
		if (mp_State != EVirtualMachineState_Running || !mp_pVirtualMachine)
			return;

		VZVirtualMachineState State = fsp_GetMachineState(mp_pVirtualMachine, mp_pQueue);
		if (State == VZVirtualMachineStateStopped)
			mp_State = EVirtualMachineState_Stopped;
		else if (State == VZVirtualMachineStateError)
			mp_State = EVirtualMachineState_Failed;
	}

	// A stop must wait for a pending start that could still boot the machine.
	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::fp_WaitForStartSettled()
	{
		while (mp_State == EVirtualMachineState_Starting)
			co_await mp_StartSettledWaiters.f_Wait();

		co_return {};
	}

	bool fg_IsVirtualizationAvailable_MacOS()
	{
		if (__builtin_available(macOS 12.0, *))
			return VZVirtualMachine.isSupported;

		return false;
	}

	NConcurrency::TCActor<CVirtualMachineActor> fg_CreateVirtualMachine_MacOS(CVirtualMachineConfig &&_Config)
	{
		return NConcurrency::fg_ConstructActor<CVirtualMachineActor_MacOS>(fg_Move(_Config));
	}
}

#else

namespace NMib::NVirtualization
{
	bool fg_IsVirtualizationAvailable_MacOS()
	{
		return false;
	}

	NConcurrency::TCActor<CVirtualMachineActor> fg_CreateVirtualMachine_MacOS(CVirtualMachineConfig &&_Config)
	{
		DMibError("Virtualization is not available on this host");
	}
}

#endif
