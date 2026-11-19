// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Virtualization_Platform_MacOS.h"

#include <Mib/File/File>
#include <Mib/Concurrency/LogError>
#include <Mib/Concurrency/AsyncDestroy>

#import <AppKit/AppKit.h>

#include <pthread.h>
#include <signal.h>
#include <sys/un.h>

// The VM backend requires macOS 12. Guard newer APIs at the call site or when creating the options that enable them.
#pragma clang diagnostic ignored "-Wunguarded-availability-new"

namespace NMib::NVirtualization
{
	bool fg_HasGraphicalSession_MacOS()
	{
		CFDictionaryRef pSession = CGSessionCopyCurrentDictionary();
		if (!pSession)
			return false;

		CFRelease(pSession);
		return true;
	}
}

// The SDK declares macOS guest types only when targeting Apple silicon.
#if defined(__arm64__)

// Only the installation queue accesses these fields.
@interface MalterlibVirtualMachineInstallation : NSObject
{
@public
	VZVirtualMachine *m_pVirtualMachine;
	VZMacOSInstaller *m_pInstaller;
	bool m_bInstalled;
}
@end

@implementation MalterlibVirtualMachineInstallation
@end

@interface MalterlibVirtualMachineWindowController : NSObject <NSWindowDelegate, VZVirtualMachineDelegate, NSApplicationDelegate>
{
@public
	VZVirtualMachine *m_pVirtualMachine;
	NSWindow *m_pWindow;
	NSString *m_pError;
	dispatch_source_t m_pTerminateSignalSource;
	dispatch_source_t m_pInterruptSignalSource;
	struct sigaction m_PreviousTerminateAction;
	struct sigaction m_PreviousInterruptAction;
	bool m_bHostedSession;
	bool m_bRequestedStop;
	umint m_nDeferredStopRequests;
	bool m_bDone;
}

- (void)endSession;
- (void)startDidFinish;

@end

@implementation MalterlibVirtualMachineWindowController

- (void)endSession
{
	if (m_bDone)
		return;

	m_bDone = true;

	if (m_pTerminateSignalSource)
	{
		dispatch_source_cancel(m_pTerminateSignalSource);
		m_pTerminateSignalSource = nullptr;
		sigaction(SIGTERM, &m_PreviousTerminateAction, nullptr);
	}
	if (m_pInterruptSignalSource)
	{
		dispatch_source_cancel(m_pInterruptSignalSource);
		m_pInterruptSignalSource = nullptr;
		sigaction(SIGINT, &m_PreviousInterruptAction, nullptr);
	}

	m_pWindow.delegate = nullptr;
	[m_pWindow close];

	// Posting an event wakes an idle AppKit event loop so the stop request can take effect.
	[NSApp stop: nullptr];
	[
		NSApp
		postEvent:
		[
			NSEvent
			otherEventWithType: NSEventTypeApplicationDefined
			location: NSZeroPoint
			modifierFlags: 0
			timestamp: 0
			windowNumber: 0
			context: nullptr
			subtype: 0
			data1: 0
			data2: 0
		]
		atStart: NO
	];
}

- (void)requestStop
{
	if (m_bDone)
		return;

	VZVirtualMachineState State = m_pVirtualMachine.state;
	if (State == VZVirtualMachineStateStopped || State == VZVirtualMachineStateError)
	{
		[self endSession];
		return;
	}

	// Virtualization.framework rejects stop requests during startup.
	if (State == VZVirtualMachineStateStarting)
	{
		++m_nDeferredStopRequests;
		return;
	}

	if (State == VZVirtualMachineStateStopping)
		return;

	// An accepted request only signals the guest. Keep the session open until the machine stops.
	if (!m_bRequestedStop && [m_pVirtualMachine canRequestStop])
	{
		m_bRequestedStop = true;

		NSError *pError = nullptr;
		if ([m_pVirtualMachine requestStopWithError: &pError])
		{
			// The process hosting the window must be able to exit even if the guest ignores shutdown and nobody repeats the request.
			if (m_bHostedSession)
			{
				constexpr int64_t c_StopGracePeriodSeconds = 30;
				dispatch_after
					(
						dispatch_time(DISPATCH_TIME_NOW, c_StopGracePeriodSeconds * int64_t(NSEC_PER_SEC))
						, dispatch_get_main_queue()
						, ^
						{
							[self requestStop];
						}
					)
				;
			}

			return;
		}

		DMibLogWithCategory
			(
				Malterlib/Virtualization
				, Warning
				, "Forcing the guest to stop because the shutdown request failed: {}"
				, NMib::NStr::CStr(pError ? [[pError localizedDescription] UTF8String] : "No error was reported")
			)
		;
	}

	[
		m_pVirtualMachine
		stopWithCompletionHandler: ^(NSError *_pStopError)
		{
			if (_pStopError)
			{
				// The guest may have shut down during the request. Check the machine state before ending the session.
				VZVirtualMachineState StopState = m_pVirtualMachine.state;
				if (StopState != VZVirtualMachineStateStopped && StopState != VZVirtualMachineStateError)
				{
					DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to stop the virtual machine: {}", NMib::NStr::CStr([[_pStopError localizedDescription] UTF8String]));
					return;
				}

				if (StopState == VZVirtualMachineStateError && !m_pError)
					m_pError = [_pStopError localizedDescription];
			}

			[self endSession];
		}
	];
}

- (void)startDidFinish
{
	// Replay every request after startup so a second request can force a stop.
	umint nRequests = m_nDeferredStopRequests;
	m_nDeferredStopRequests = 0;

	for (umint iRequest = 0; iRequest < nRequests; ++iRequest)
		[self requestStop];
}

// After cancelling the source, restore the signal action saved in o_pPreviousAction.
- (dispatch_source_t)makeStopSignalSource: (int)_Signal previousAction: (struct sigaction *)o_pPreviousAction
{
	struct sigaction IgnoreAction = {};
	IgnoreAction.sa_handler = SIG_IGN;
	sigemptyset(&IgnoreAction.sa_mask);
	sigaction(_Signal, &IgnoreAction, o_pPreviousAction);

	dispatch_source_t pSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)_Signal, 0, dispatch_get_main_queue());
	// The dispatch source stays alive while its handler runs. An unretained capture avoids a retain cycle with the handler.
	__unsafe_unretained dispatch_source_t pWeakSource = pSource;
	dispatch_source_set_event_handler
		(
			pSource
			, ^
			{
				// Dispatch can coalesce multiple signals into one call. Handle each signal so a second request can force the guest to stop.
				for (unsigned long iSignal = 0, nSignals = dispatch_source_get_data(pWeakSource); iSignal < nSignals; ++iSignal)
					[self requestStop];
			}
		)
	;
	dispatch_resume(pSource);

	return pSource;
}

- (void)installHostStopSignalHandlers
{
	m_pTerminateSignalSource = [self makeStopSignalSource: SIGTERM previousAction: &m_PreviousTerminateAction];
	m_pInterruptSignalSource = [self makeStopSignalSource: SIGINT previousAction: &m_PreviousInterruptAction];
}

- (BOOL)windowShouldClose: (NSWindow *)_pSender
{
	if (m_bDone)
		return YES;

	if (m_bHostedSession)
	{
		[m_pWindow orderOut: nullptr];
		return NO;
	}

	[self requestStop];

	return NO;
}

// Keep AppKit running until the guest stops. Terminating the process immediately would cut off the guest's shutdown.
- (NSApplicationTerminateReply)applicationShouldTerminate: (NSApplication *)_pApplication
{
	[self requestStop];

	return NSTerminateCancel;
}

- (BOOL)applicationShouldHandleReopen: (NSApplication *)_pApplication hasVisibleWindows: (BOOL)_bHasVisibleWindows
{
	[m_pWindow makeKeyAndOrderFront: nullptr];
	return NO;
}

- (void)guestDidStopVirtualMachine: (VZVirtualMachine *)_pVirtualMachine
{
	[self endSession];
}

- (void)virtualMachine: (VZVirtualMachine *)_pVirtualMachine didStopWithError: (NSError *)_pStopError
{
	if (!m_pError)
		m_pError = [_pStopError localizedDescription];

	[self endSession];
}

@end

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

		// Create the file exclusively. A nonzero _Size sets its final length. With null _pContents the file reads as zeros and can be
		// sparse. On failure, try to remove any file created here and return the error. An empty string means success.
		NStr::CStr fg_CreateNewFile(NStr::CStr const &_Path, NSData *_pContents, uint64 _Size)
		{
			// The bundle contains the guest's disk and identity. Restrict access to the owner.
			int File = open(_Path.f_GetStr(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
			if (File < 0)
				return "Failed to create {}: {}"_f << _Path << strerror(errno);

			int Error = 0;
			uint8 const *pData = (uint8 const *)_pContents.bytes;
			umint nRemaining = _pContents.length;
			while (nRemaining && !Error)
			{
				ssize_t nWritten = write(File, pData, nRemaining);
				if (nWritten < 0)
				{
					if (errno != EINTR)
						Error = errno;

					continue;
				}

				pData += nWritten;
				nRemaining -= umint(nWritten);
			}

			if (!Error && _Size && ftruncate(File, off_t(_Size)) != 0)
				Error = errno;

			if (close(File) != 0 && !Error)
				Error = errno;

			if (!Error)
				return {};

			if (unlink(_Path.f_GetStr()) != 0)
				DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to remove partially written {}: {}", _Path, strerror(errno));

			return "Failed to write {}: {}"_f << _Path << strerror(Error);
		}

		struct CCreatedBundleFiles
		{
			void f_Remove() const;

			TCVector<NStr::CStr> m_Files;
			NStr::CStr m_Directory; // Cleanup only removes the directory if the initial check found no directory.
		};

		void CCreatedBundleFiles::f_Remove() const
		{
			for (auto &File : m_Files)
			{
				if (unlink(File.f_GetStr()) != 0 && errno != ENOENT)
					DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to remove {} from the incomplete bundle: {}", File, strerror(errno));
			}

			if (!m_Directory.f_IsEmpty() && rmdir(m_Directory.f_GetStr()) != 0)
				DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to remove the incomplete bundle directory {}: {}", m_Directory, strerror(errno));
		}

		// The result owns cleanup until f_Release so cleanup still runs if an aborted caller never receives the result.
		struct CIncompleteBundle
		{
			CIncompleteBundle() = default;
			CIncompleteBundle(CIncompleteBundle &&_Other);
			~CIncompleteBundle();

			CIncompleteBundle &operator = (CIncompleteBundle &&_Other);
			CCreatedBundleFiles f_Release();

			CCreatedBundleFiles m_Created;
		};

		CIncompleteBundle::CIncompleteBundle(CIncompleteBundle &&_Other)
			: m_Created(_Other.f_Release())
		{
		}

		CIncompleteBundle::~CIncompleteBundle()
		{
			m_Created.f_Remove();
		}

		CIncompleteBundle &CIncompleteBundle::operator = (CIncompleteBundle &&_Other)
		{
			if (this != &_Other)
			{
				m_Created.f_Remove();
				m_Created = _Other.f_Release();
			}

			return *this;
		}

		CCreatedBundleFiles CIncompleteBundle::f_Release()
		{
			CCreatedBundleFiles Created = fg_Move(m_Created);
			m_Created = {};
			return Created;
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

		using NPrivate::TCBlockCapture;

		struct CMachineHostResources
		{
			NConcurrency::TCActor<NPrivate::CIsolatedNetwork> m_IsolatedNetwork;
			NStr::CStr m_GuestAddress; // The reservation can exist before the guest starts DHCP.
			NPrivate::CHostSocketForwards m_SocketForwards;
		};

		// Choose the MAC address before starting vmnet so the DHCP reservation and the virtual network device use the same address. An
		// empty result means success.
		NStr::CStr fg_PrepareIsolatedNetworkMACAddress(CVirtualMachineConfig &o_Config, NPrivate::CEthernetAddress &o_Address)
		{
			VZMACAddress *pMACAddress = nullptr;
			if (o_Config.m_MACAddress.f_IsEmpty())
			{
				pMACAddress = [VZMACAddress randomLocallyAdministeredAddress];
				o_Config.m_MACAddress = fg_FromNSString(pMACAddress.string);
			}
			else
			{
				NStr::CStr Error = fg_CheckConvertible(o_Config.m_MACAddress, "MAC address");
				if (!Error.f_IsEmpty())
					return Error;

				pMACAddress = [[VZMACAddress alloc] initWithString: fg_ToNSString(o_Config.m_MACAddress)];
				if (!pMACAddress)
					return "Invalid MAC address '{}'"_f << o_Config.m_MACAddress;
			}

			ether_addr_t EthernetAddress = pMACAddress.ethernetAddress;
			memcpy(o_Address.m_Octets, EthernetAddress.octet, sizeof(o_Address.m_Octets));

			return {};
		}

		// Request destruction of the forwarding and network actors, then clear the listener and guest address before returning the future.
		NConcurrency::TCFuture<void> fg_ReleaseHostResources(CMachineHostResources &&_Resources)
		{
			NConcurrency::TCFutureVector<void> Destroys;
			if (_Resources.m_SocketForwards.m_Actor)
				fg_Move(_Resources.m_SocketForwards.m_Actor).f_Destroy() > Destroys;

			if (_Resources.m_IsolatedNetwork)
				fg_Move(_Resources.m_IsolatedNetwork).f_Destroy() > Destroys;

			_Resources.m_SocketForwards.m_pListener = nullptr;
			_Resources.m_GuestAddress.f_Clear();

			return fg_AllDone(Destroys);
		}

		// For isolated networking, pass the guest end of the socket pair for the configured MAC address. The attachment retains the NSFileHandle,
		// which owns the descriptor and closes it on deallocation. Shared NAT ignores _pIsolatedNetworkFile.
		// Serialize starts that use the same data disk. A failed configuration can remove a newly created image. Only one running machine
		// may write to an image at a time.
		auto fg_CreateConfiguration(CVirtualMachineConfig const &_Config, NNetwork::CInheritedSocketHandle *_pIsolatedNetworkFile, CMachineHostResources &o_Resources, NSError **o_pError)
			-> VZVirtualMachineConfiguration *
		{
			if (_Config.m_BundleDirectory.f_IsEmpty())
			{
				if (o_pError)
					*o_pError = fg_CreateError("No bundle directory is configured");

				return nullptr;
			}

			if (!fg_CheckConvertible(_Config.m_BundleDirectory, "Bundle directory", o_pError))
				return nullptr;

			// Match image creation by resolving .. lexically. A POSIX lookup that follows a symlink first can resolve to a different bundle.
			CStr BundleDirectory = NFile::CFile::fs_GetExpandedPath(_Config.m_BundleDirectory);

			CStr HardwareModelPath = BundleDirectory / "HardwareModel";
			CStr MachineIdentifierPath = BundleDirectory / "MachineIdentifier";
			CStr AuxiliaryStoragePath = BundleDirectory / "AuxiliaryStorage";
			CStr DiskPath = BundleDirectory / "Disk.img";
			CStr ResourceMinimumsPath = BundleDirectory / "ResourceMinimums";

			constexpr uint64 c_BytesPerMB = 1024ull * 1024ull;
			uint64 MemoryMB = _Config.m_MemoryMB ? _Config.m_MemoryMB : 4096;
			if (MemoryMB > TCLimitsInt<uint64>::mc_Max / c_BytesPerMB)
			{
				if (o_pError)
					*o_pError = fg_CreateError("The requested memory size of {} MiB is too large"_f << MemoryMB);

				return nullptr;
			}

			uint64 nCPUs = _Config.m_CPUCount ? _Config.m_CPUCount : 4;
			uint64 MemorySize = MemoryMB * c_BytesPerMB;

			if ([[NSFileManager defaultManager] fileExistsAtPath: fg_ToNSString(ResourceMinimumsPath)])
			{
				NSData *pResourceMinimumsData = fg_ReadBundleFile(ResourceMinimumsPath, o_pError);
				if (!pResourceMinimumsData)
					return nullptr;

				NSDictionary *pResourceMinimums = [NSPropertyListSerialization propertyListWithData: pResourceMinimumsData options: NSPropertyListImmutable format: nullptr error: nullptr];
				NSNumber *pMinimumCPUCount = nullptr;
				NSNumber *pMinimumMemorySize = nullptr;
				if ([pResourceMinimums isKindOfClass: [NSDictionary class]])
				{
					pMinimumCPUCount = pResourceMinimums[@"MinimumCPUCount"];
					pMinimumMemorySize = pResourceMinimums[@"MinimumMemorySize"];
				}

				if (![pMinimumCPUCount isKindOfClass: [NSNumber class]] || ![pMinimumMemorySize isKindOfClass: [NSNumber class]])
				{
					if (o_pError)
						*o_pError = fg_CreateError("{} contains invalid CPU or memory requirements"_f << ResourceMinimumsPath);

					return nullptr;
				}

				// The restore image's resource minimums still apply when starting the installed guest.
				nCPUs = fg_Max(nCPUs, uint64(pMinimumCPUCount.unsignedLongLongValue));
				MemorySize = fg_Max(MemorySize, uint64(pMinimumMemorySize.unsignedLongLongValue));
			}

			VZVirtualMachineConfiguration *pConfiguration = [[VZVirtualMachineConfiguration alloc] init];

			pConfiguration.CPUCount = nCPUs;
			pConfiguration.memorySize = MemorySize;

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

			// If configuration fails, try to remove only the images created here. Preserve existing disk images.
			TCVector<CStr> CreatedDataDiskImages;
			auto RemoveCreatedDataDiskImages = g_OnScopeExit / [&]
				{
					for (auto &ImagePath : CreatedDataDiskImages)
					{
						if (unlink(ImagePath.f_GetStr()) != 0)
							DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to remove data disk image {} after configuration failed: {}", ImagePath, strerror(errno));
					}
				}
			;

			{
				NSMutableArray *pStorageDevices = [[NSMutableArray alloc] init];

				VZDiskImageStorageDeviceAttachment *pDiskAttachment = [[VZDiskImageStorageDeviceAttachment alloc] initWithURL: fg_ToFileURL(DiskPath) readOnly: false error: o_pError];
				if (!pDiskAttachment)
					return nullptr;

				[pStorageDevices addObject: [[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment: pDiskAttachment]];

				// Check the path strings, size bounds and identifiers for all disks before creating any images.
				constexpr uint64 c_BytesPerGB = 1024ull * 1024ull * 1024ull;
				for (auto &DataDisk : _Config.m_DataDisks)
				{
					if (DataDisk.m_ImagePath.f_IsEmpty())
					{
						if (o_pError)
							*o_pError = fg_CreateError("A data disk has no image path");

						return nullptr;
					}

					if
					(
						!fg_CheckConvertible(DataDisk.m_ImagePath, "Data disk image path", o_pError)
						|| !fg_CheckConvertible(DataDisk.m_DeviceIdentifier, "Data disk device identifier", o_pError)
					)
					{
						return nullptr;
					}

					if (DataDisk.m_SizeGB > uint64(TCLimitsInt<off_t>::mc_Max) / c_BytesPerGB)
					{
						if (o_pError)
							*o_pError = fg_CreateError("The requested size for data disk image {} is too large ({} GiB)"_f << DataDisk.m_ImagePath << DataDisk.m_SizeGB);

						return nullptr;
					}

					if (DataDisk.m_DeviceIdentifier.f_IsEmpty())
						continue;

					if (!__builtin_available(macOS 12.3, *))
					{
						if (o_pError)
							*o_pError = fg_CreateError("Data disk identifiers require macOS 12.3 or later on the host");

						return nullptr;
					}

					if (![VZVirtioBlockDeviceConfiguration validateBlockDeviceIdentifier: fg_ToNSString(DataDisk.m_DeviceIdentifier) error: o_pError])
						return nullptr;
				}

				for (auto &DataDisk : _Config.m_DataDisks)
				{
					// Resolve .. lexically so POSIX lookups and the attachment URL name the same file even when the path contains a symlink.
					CStr ImagePath = NFile::CFile::fs_GetExpandedPath(DataDisk.m_ImagePath);

					if (access(ImagePath.f_GetStr(), F_OK) != 0)
					{
						uint64 SizeGB = DataDisk.m_SizeGB ? DataDisk.m_SizeGB : 64;

						CStr ImageDirectory = NFile::CFile::fs_GetPath(ImagePath);
						if
						(
							!ImageDirectory.f_IsEmpty()
							&& ![[NSFileManager defaultManager] createDirectoryAtURL: fg_ToFileURL(ImageDirectory) withIntermediateDirectories: true attributes: nullptr error: o_pError]
						)
						{
							return nullptr;
						}

						CStr TemporaryPath = "{}.{}.creating"_f << ImagePath << arc4random();
						// Restrict guest disk contents to the owner.
						int DataDiskFile = open(TemporaryPath.f_GetStr(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
						if (DataDiskFile < 0)
						{
							if (o_pError)
								*o_pError = fg_CreateError("Failed to create data disk image {}: {}"_f << TemporaryPath << strerror(errno));

							return nullptr;
						}

						bool bSized = ftruncate(DataDiskFile, off_t(SizeGB * c_BytesPerGB)) == 0;
						int SizeError = errno;
						close(DataDiskFile);

						// Link the image only after sizing it. If the destination appeared in the meantime, link leaves that image intact.
						int PublishError = 0;
						if (bSized)
						{
							if (link(TemporaryPath.f_GetStr(), ImagePath.f_GetStr()) == 0)
								CreatedDataDiskImages.f_Insert(ImagePath);
							else if (errno != EEXIST)
								PublishError = errno;
						}

						if (unlink(TemporaryPath.f_GetStr()) != 0)
							DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to remove temporary data disk image {}: {}", TemporaryPath, strerror(errno));

						if (!bSized)
						{
							if (o_pError)
								*o_pError = fg_CreateError("Failed to set the size of data disk image {}: {}"_f << ImagePath << strerror(SizeError));

							return nullptr;
						}

						if (PublishError)
						{
							if (o_pError)
								*o_pError = fg_CreateError("Failed to create data disk image {}: {}"_f << ImagePath << strerror(PublishError));

							return nullptr;
						}
					}

					VZDiskImageStorageDeviceAttachment *pDataDiskAttachment =
						[
							[VZDiskImageStorageDeviceAttachment alloc]
							initWithURL: fg_ToFileURL(ImagePath)
							readOnly: false
							error: o_pError
						]
					;
					if (!pDataDiskAttachment)
						return nullptr;

					VZVirtioBlockDeviceConfiguration *pDataDiskDevice = [[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment: pDataDiskAttachment];
					if (!DataDisk.m_DeviceIdentifier.f_IsEmpty())
						pDataDiskDevice.blockDeviceIdentifier = fg_ToNSString(DataDisk.m_DeviceIdentifier);

					[pStorageDevices addObject: pDataDiskDevice];
				}

				pConfiguration.storageDevices = pStorageDevices;
			}

			if (!_Config.m_HostSocketForwards.f_IsEmpty())
			{
				TCMap<uint32, CStr> Forwards;
				for (auto &Forward : _Config.m_HostSocketForwards)
				{
					if (!fg_CheckConvertible(Forward.m_SocketPath, "Host socket path", o_pError))
						return nullptr;

					if (Forward.m_SocketPath.f_IsEmpty() || Forward.m_SocketPath.f_GetLen() >= sizeof(sockaddr_un::sun_path))
					{
						if (o_pError)
							*o_pError = fg_CreateError("Host socket path '{}' for port {} is empty or too long"_f << Forward.m_SocketPath << Forward.m_Port);

						return nullptr;
					}

					if (Forwards.f_FindEqual(Forward.m_Port))
					{
						if (o_pError)
							*o_pError = fg_CreateError("Port {} is forwarded more than once"_f << Forward.m_Port);

						return nullptr;
					}

					Forwards[Forward.m_Port] = Forward.m_SocketPath;
				}

				pConfiguration.socketDevices = @[[[VZVirtioSocketDeviceConfiguration alloc] init]];

				// Each established connection uses two descriptors. Allow for other guests and host files when setting the limit.
				uint32 MaxConnections = _Config.m_MaxHostSocketForwardConnections ? _Config.m_MaxHostSocketForwardConnections : 256;
				o_Resources.m_SocketForwards = NPrivate::fg_CreateHostSocketForwards(fg_Move(Forwards), MaxConnections);
			}

			{
				VZVirtioNetworkDeviceConfiguration *pNetwork = [[VZVirtioNetworkDeviceConfiguration alloc] init];

				VZMACAddress *pMACAddress = nullptr;
				if (!_Config.m_MACAddress.f_IsEmpty())
				{
					if (!fg_CheckConvertible(_Config.m_MACAddress, "MAC address", o_pError))
						return nullptr;

					pMACAddress = [[VZMACAddress alloc] initWithString: fg_ToNSString(_Config.m_MACAddress)];
					if (!pMACAddress)
					{
						if (o_pError)
							*o_pError = fg_CreateError("Invalid MAC address '{}'"_f << _Config.m_MACAddress);

						return nullptr;
					}
				}

				if (pMACAddress)
					pNetwork.MACAddress = pMACAddress;

				switch (_Config.m_Network)
				{
				case EVirtualMachineNetwork_NAT: pNetwork.attachment = [[VZNATNetworkDeviceAttachment alloc] init]; break;
				case EVirtualMachineNetwork_Isolated:
					{
						if (!_pIsolatedNetworkFile)
						{
							if (o_pError)
								*o_pError = fg_CreateError("The isolated network was not started");

							return nullptr;
						}

						int GuestFile = int(umint(_pIsolatedNetworkFile->f_Detach()));
						NSFileHandle *pGuestFile = [[NSFileHandle alloc] initWithFileDescriptor: GuestFile closeOnDealloc: YES];
						pNetwork.attachment = [[VZFileHandleNetworkDeviceAttachment alloc] initWithFileHandle: pGuestFile];
					}
					break;
				default:
					if (o_pError)
						*o_pError = fg_CreateError("Unknown virtual machine network mode {}"_f << uint32(_Config.m_Network));

					return nullptr;
				}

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

			if (_Config.m_bGraphics)
			{
				VZMacGraphicsDeviceConfiguration *pGraphics = [[VZMacGraphicsDeviceConfiguration alloc] init];
				pGraphics.displays = @[[[VZMacGraphicsDisplayConfiguration alloc] initWithWidthInPixels: 2560 heightInPixels: 1600 pixelsPerInch: 226]];
				pConfiguration.graphicsDevices = @[pGraphics];

				// The Mac keyboard and trackpad require macOS 13 or later in the guest. Older guests recognize the USB devices.
				if (@available(macOS 14.0, *))
					pConfiguration.keyboards = @[[[VZMacKeyboardConfiguration alloc] init], [[VZUSBKeyboardConfiguration alloc] init]];
				else
					pConfiguration.keyboards = @[[[VZUSBKeyboardConfiguration alloc] init]];

				if (@available(macOS 13.0, *))
					pConfiguration.pointingDevices = @[[[VZMacTrackpadConfiguration alloc] init], [[VZUSBScreenCoordinatePointingDeviceConfiguration alloc] init]];
				else
					pConfiguration.pointingDevices = @[[[VZUSBScreenCoordinatePointingDeviceConfiguration alloc] init]];
			}

			if (![pConfiguration validateWithError: o_pError])
				return nullptr;

			RemoveCreatedDataDiskImages.f_Clear();
			return pConfiguration;
		}

		// Pass an empty o_Error. A null result with no error requests a normal start.
		// Provisioning requires macOS 27 or later on the host and in the SDK. Only the first boot after restore uses the settings. Guests
		// older than macOS 27 ignore them.
		VZVirtualMachineStartOptions *fg_CreateStartOptions(CVirtualMachineConfig const &_Config, CStr &o_Error)
		{
			auto &Provisioning = _Config.m_Provisioning;
			if (!Provisioning)
				return nullptr;

			o_Error = fg_CheckConvertible(Provisioning.m_FullName, "Provisioning full name");
			if (o_Error.f_IsEmpty())
				o_Error = fg_CheckConvertible(Provisioning.m_Username, "Provisioning username");
			if (o_Error.f_IsEmpty() && !fg_ToNSString(Provisioning.m_Password))
				o_Error = "The provisioning password is not valid UTF-8";
			if (!o_Error.f_IsEmpty())
				return nullptr;

#	if defined(MAC_OS_VERSION_27_0) && __MAC_OS_X_VERSION_MAX_ALLOWED >= MAC_OS_VERSION_27_0
			if (@available(macOS 27.0, *))
			{
				VZMacGuestProvisioningOptions *pProvisioning = [[VZMacGuestProvisioningOptions alloc] init];
				pProvisioning.fullName = fg_ToNSString(Provisioning.m_FullName.f_IsEmpty() ? Provisioning.m_Username : Provisioning.m_FullName);
				pProvisioning.username = fg_ToNSString(Provisioning.m_Username);
				pProvisioning.password = fg_ToNSString(Provisioning.m_Password);
				pProvisioning.logsInAutomatically = Provisioning.m_bAutoLogin;
				pProvisioning.enablesRemoteLogin = Provisioning.m_bEnableRemoteLogin;

				VZMacOSVirtualMachineStartOptions *pStartOptions = [[VZMacOSVirtualMachineStartOptions alloc] init];

				NSError *pError = nullptr;
				if (![pStartOptions setGuestProvisioningOptions: pProvisioning error: &pError])
				{
					o_Error = "Invalid guest provisioning options: {}"_f << fg_FromNSString([pError localizedDescription]);
					return nullptr;
				}

				return pStartOptions;
			}

			o_Error = "Guest provisioning requires macOS 27 or later on the host";
#	else
			o_Error = "Guest provisioning requires a build with the macOS 27 SDK or later";
#	endif
			return nullptr;
		}
	}

	struct CVirtualMachineActor_MacOS : public CVirtualMachineActor
	{
		struct CConfigurationResult
		{
			VZVirtualMachineConfiguration *m_pConfiguration = nullptr;
			CMachineHostResources m_HostResources;
			NStr::CStr m_Error;
		};

		CVirtualMachineActor_MacOS(CVirtualMachineConfig &&_Config);

		NConcurrency::TCFuture<void> f_Start() override;
		NConcurrency::TCFuture<void> f_Stop() override;
		NConcurrency::TCFuture<bool> f_WaitForStop(fp64 _TimeoutSeconds) override;
		NConcurrency::TCFuture<void> f_ForceStop() override;
		NConcurrency::TCFuture<EVirtualMachineState> f_GetState() override;
		NConcurrency::TCFuture<EVirtualMachineCapability> f_GetCapabilities() override;
		NConcurrency::TCFuture<NStr::CStr> f_GetGuestAddress() override;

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
		NConcurrency::TCFuture<void> fp_ReleaseHostResources();
		void fp_ReleaseHostResourcesInBackground();

		CVirtualMachineConfig mp_Config;
		CMachineHostResources mp_HostResources;    // A failed stop must leave the network and socket forwards intact while the guest still runs.
		VZVirtualMachine *mp_pVirtualMachine = nullptr;
		dispatch_queue_t mp_pQueue = nullptr;
		EVirtualMachineState mp_State = EVirtualMachineState_Stopped;
		umint mp_nStopsInFlight = 0;               // Starts wait for pending stops before replacing the machine.
		umint mp_nHostResourceReleasesInFlight = 0;
		CTransitionWaiters mp_StartResultWaiters;
		CTransitionWaiters mp_StartSettledWaiters; // Stops wait for startup to finish even if startup fails.
		CTransitionWaiters mp_NoStopsInFlightWaiters;
		CTransitionWaiters mp_ForceStopResultWaiters;
		CTransitionWaiters mp_GracefulStopResultWaiters;
		CTransitionWaiters mp_HostResourcesReleasedWaiters;
		bool mp_bFrameworkStopPending = false;
		bool mp_bGracefulStopInFlight = false;
	};

	CVirtualMachineActor_MacOS::CVirtualMachineActor_MacOS(CVirtualMachineConfig &&_Config)
		: mp_Config(fg_Move(_Config))
	{
		// A provisioned guest needs a display to finish its first boot.
		if (mp_Config.m_Provisioning)
			mp_Config.m_bGraphics = true;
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
		{
			fp_ReleaseHostResourcesInBackground();
			co_return Result.f_GetException();
		}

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

	// Wait without requesting shutdown. The first poll outside the starting state selects the machine. A later start cannot redirect the wait to another machine.
	// Return true if there is no machine to watch or the selected machine has stopped or failed. Otherwise return false once the half-second polling intervals
	// add up to _TimeoutSeconds. Startup counts toward the timeout and scheduling delays can extend the wait.
	NConcurrency::TCFuture<bool> CVirtualMachineActor_MacOS::f_WaitForStop(fp64 _TimeoutSeconds)
	{
		VZVirtualMachine *pObservedMachine = nullptr;
		dispatch_queue_t pObservedQueue = nullptr;

		for (fp64 Waited = 0.0;; Waited += 0.5)
		{
			if (!pObservedMachine && mp_State != EVirtualMachineState_Starting)
			{
				if (!mp_pVirtualMachine)
					co_return true;

				pObservedMachine = mp_pVirtualMachine;
				pObservedQueue = mp_pQueue;
			}

			if (pObservedMachine)
			{
				VZVirtualMachineState State = fsp_GetMachineState(pObservedMachine, pObservedQueue);
				if (State == VZVirtualMachineStateStopped || State == VZVirtualMachineStateError)
				{
					fp_UpdateStateFromMachine();
					co_return true;
				}
			}

			if (Waited >= _TimeoutSeconds)
				co_return false;

			co_await NConcurrency::fg_Timeout(0.5);
		}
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

		if (Result)
		{
			mp_State = EVirtualMachineState_Stopped;
			co_await fp_ReleaseHostResources();
		}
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

			// Release resources here if the guest stopped during the request. Later state checks only refresh running machines.
			if (mp_State != EVirtualMachineState_Running)
				co_await fp_ReleaseHostResources();
		}

		// Keep this stop pending through cleanup so concurrent callers receive the same result.
		mp_bFrameworkStopPending = false;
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

	// Return the reserved IPv4 address as soon as it is known, even during startup. Return an empty string without an isolated network.
	NConcurrency::TCFuture<NStr::CStr> CVirtualMachineActor_MacOS::f_GetGuestAddress()
	{
		fp_UpdateStateFromMachine();

		co_return mp_HostResources.m_GuestAddress;
	}

	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::fp_Destroy()
	{
		co_await f_ForceStop().f_Wrap() > fg_LogError("Malterlib/Virtualization", "Failed to stop the virtual machine during actor destruction");

		mp_pVirtualMachine = nullptr;
		mp_pQueue = nullptr;

		co_await fp_ReleaseHostResources();

		co_return co_await CActor::fp_Destroy();
	}

	// A previous call may already have moved the resources out. Wait for that cleanup before reusing the machine.
	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::fp_ReleaseHostResources()
	{
		if (!mp_HostResources.m_IsolatedNetwork && !mp_HostResources.m_SocketForwards.m_Actor)
		{
			mp_HostResources = {};

			if (mp_nHostResourceReleasesInFlight)
				co_await mp_HostResourcesReleasedWaiters.f_Wait();

			co_return {};
		}

		++mp_nHostResourceReleasesInFlight;
		auto ReleaseDone = g_OnScopeExit / [this]
			{
				if (--mp_nHostResourceReleasesInFlight == 0)
					mp_HostResourcesReleasedWaiters.f_Release();
			}
		;

		co_await fg_ReleaseHostResources(fg_Move(mp_HostResources)).f_Wrap()
			> NConcurrency::fg_LogError("Malterlib/Virtualization", "Failed to release host resources for the virtual machine")
		;

		co_return {};
	}

	// Clear the guest address without waiting for cleanup to finish. A new start and actor destruction wait for cleanup. A stop that
	// finds no machine can return sooner.
	void CVirtualMachineActor_MacOS::fp_ReleaseHostResourcesInBackground()
	{
		fp_ReleaseHostResources() > fg_LogError("Malterlib/Virtualization", "Failed to release host resources for the virtual machine");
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
				co_await fp_ReleaseHostResources();
				co_return {};
			}

			co_await NConcurrency::fg_Timeout(c_ShutdownPollInterval);
		}

		co_await f_ForceStop();

		co_return {};
	}

	NConcurrency::TCFuture<void> CVirtualMachineActor_MacOS::fp_StartMachine()
	{
		co_await fp_ReleaseHostResources();

		CStr StartOptionsError;
		VZVirtualMachineStartOptions *pStartOptions = nullptr;

		// Provisioning can create autoreleased objects on a worker thread without an autorelease pool.
		@autoreleasepool
		{
			pStartOptions = fg_CreateStartOptions(mp_Config, StartOptionsError);
		}

		// Reject invalid provisioning before configuration can create disk images.
		if (!StartOptionsError.f_IsEmpty())
			co_return DMibErrorInstance(StartOptionsError);

		CVirtualMachineConfig Config = mp_Config;
		NStorage::TCOptional<NNetwork::CInheritedSocketHandle> IsolatedNetworkFile;

		if (Config.m_Network == EVirtualMachineNetwork_Isolated)
		{
			NPrivate::CEthernetAddress GuestMACAddress;
			CStr MACAddressError;
			@autoreleasepool
			{
				MACAddressError = fg_PrepareIsolatedNetworkMACAddress(Config, GuestMACAddress);
			}

			if (!MACAddressError.f_IsEmpty())
				co_return DMibErrorInstance("Failed to create virtual machine configuration: {}"_f << MACAddressError);

			mp_HostResources.m_IsolatedNetwork = NConcurrency::fg_ConstructActor<NPrivate::CIsolatedNetwork>();
			auto NetworkResult = co_await mp_HostResources.m_IsolatedNetwork(&NPrivate::CIsolatedNetwork::f_Start, GuestMACAddress).f_Wrap();
			if (!NetworkResult)
				co_return DMibErrorInstance("Failed to create virtual machine configuration: {}"_f << NetworkResult.f_GetExceptionStr());

			if (f_IsDestroyed())
				co_return DMibErrorInstance("The virtual machine was destroyed while starting");

			mp_HostResources.m_GuestAddress = NetworkResult->m_GuestAddress;
			IsolatedNetworkFile = fg_Move(NetworkResult->m_GuestFile);
		}

		// The blocking actor needs its own copy of the configuration because the work can outlive the machine actor.
		CConfigurationResult ConfigurationResult;
		{
			auto BlockingActorCheckout = NConcurrency::fg_BlockingActor();

			ConfigurationResult = co_await
				(
					NConcurrency::g_Dispatch(BlockingActorCheckout) / [Config = fg_Move(Config), IsolatedNetworkFile = fg_Move(IsolatedNetworkFile)]() mutable -> CConfigurationResult
					{
						// Blocking actor threads have no autorelease pool.
						@autoreleasepool
						{
							CMachineHostResources HostResources;
							NSError *pError = nullptr;
							VZVirtualMachineConfiguration *pConfiguration = fg_CreateConfiguration(Config, IsolatedNetworkFile ? &*IsolatedNetworkFile : nullptr, HostResources, &pError);
							if (!pConfiguration)
								return {.m_Error = "Failed to create virtual machine configuration: {}"_f << fg_FromNSString([pError localizedDescription])};

							return {.m_pConfiguration = pConfiguration, .m_HostResources = fg_Move(HostResources)};
						}
					}
				)
			;
		}

		if (!ConfigurationResult.m_pConfiguration)
			co_return DMibErrorInstance(ConfigurationResult.m_Error);

		mp_HostResources.m_SocketForwards = fg_Move(ConfigurationResult.m_HostResources.m_SocketForwards);

		// Destruction can begin while the blocking actor reads the bundle. Do not boot a guest that would immediately need a forced stop.
		if (f_IsDestroyed())
			co_return DMibErrorInstance("The virtual machine was destroyed while starting");

		VZVirtualMachineConfiguration *pConfiguration = ConfigurationResult.m_pConfiguration;
		MalterlibHostSocketForwardListener *pSocketForwardListener = mp_HostResources.m_SocketForwards.m_pListener;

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
						if (pSocketForwardListener)
							[pSocketForwardListener attachToSocketDevice: (VZVirtioSocketDevice *)mp_pVirtualMachine.socketDevices.firstObject];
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

					if (pStartOptions)
						[mp_pVirtualMachine startWithOptions: pStartOptions completionHandler: fCompletion];
					else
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

	// The headless actor has no machine delegate. While the actor reports Running, observing Stopped or Error in the framework starts
	// network and socket cleanup. A pending stop handles its own cleanup.
	void CVirtualMachineActor_MacOS::fp_UpdateStateFromMachine()
	{
		if (mp_State != EVirtualMachineState_Running || !mp_pVirtualMachine)
			return;

		VZVirtualMachineState State = fsp_GetMachineState(mp_pVirtualMachine, mp_pQueue);
		if (State == VZVirtualMachineStateStopped)
			mp_State = EVirtualMachineState_Stopped;
		else if (State == VZVirtualMachineStateError)
			mp_State = EVirtualMachineState_Failed;
		else
			return;

		fp_ReleaseHostResourcesInBackground();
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

	auto fg_RunVirtualMachineWindow_MacOS
		(
			CVirtualMachineConfig &&_Config
			, CStr const &_Title
			, EVirtualMachineWindowFlag _Flags
			, NFunction::TCFunction<void (CStr const &_GuestAddress)> const &_fOnRunning
		)
		-> CStr
	{
		if (!fg_IsVirtualizationAvailable_MacOS())
			return "Virtualization is not available on this host";

		if (!pthread_main_np())
			return "Run the virtual machine window on the main thread";

		// Check for a graphical session before initializing AppKit, which needs a connection to the window server.
		if (!fg_HasGraphicalSession_MacOS())
			return "No graphical session is available for the virtual machine window";

		CStr Error = fg_CheckConvertible(_Title, "Window title");
		if (!Error.f_IsEmpty())
			return Error;

		@autoreleasepool
		{
			_Config.m_bGraphics = true;

			// Reject invalid provisioning before configuration can create disk images.
			CStr StartOptionsError;
			VZVirtualMachineStartOptions *pStartOptions = fg_CreateStartOptions(_Config, StartOptionsError);
			if (!StartOptionsError.f_IsEmpty())
				return StartOptionsError;

			// Wait for the forwarding and network actors to shut down before returning, even when startup fails.
			CMachineHostResources HostResources;
			auto ReleaseHostResources = g_OnScopeExit / [&]
				{
					try
					{
						fg_ReleaseHostResources(fg_Move(HostResources)).f_CallSync();
					}
					catch ([[maybe_unused]] NException::CException const &_Exception)
					{
						DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to release host resources for the virtual machine: {}", _Exception);
					}
				}
			;

			NStorage::TCOptional<NNetwork::CInheritedSocketHandle> IsolatedNetworkFile;
			if (_Config.m_Network == EVirtualMachineNetwork_Isolated)
			{
				NPrivate::CEthernetAddress GuestMACAddress;
				CStr MACAddressError = fg_PrepareIsolatedNetworkMACAddress(_Config, GuestMACAddress);
				if (!MACAddressError.f_IsEmpty())
					return "Failed to create virtual machine configuration: {}"_f << MACAddressError;

				HostResources.m_IsolatedNetwork = NConcurrency::fg_ConstructActor<NPrivate::CIsolatedNetwork>();
				try
				{
					auto NetworkResult = HostResources.m_IsolatedNetwork(&NPrivate::CIsolatedNetwork::f_Start, GuestMACAddress).f_CallSync();
					HostResources.m_GuestAddress = NetworkResult.m_GuestAddress;
					IsolatedNetworkFile = fg_Move(NetworkResult.m_GuestFile);
				}
				catch (NException::CException const &_Exception)
				{
					return "Failed to create virtual machine configuration: {}"_f << _Exception;
				}
			}

			NSError *pError = nullptr;
			VZVirtualMachineConfiguration *pConfiguration = fg_CreateConfiguration(_Config, IsolatedNetworkFile ? &*IsolatedNetworkFile : nullptr, HostResources, &pError);
			if (!pConfiguration)
				return "Failed to create virtual machine configuration: {}"_f << fg_FromNSString([pError localizedDescription]);

			// The AppKit view drives the machine from the main thread, so the machine must use the main queue.
			VZVirtualMachine *pVirtualMachine = [[VZVirtualMachine alloc] initWithConfiguration: pConfiguration queue: dispatch_get_main_queue()];
			if (HostResources.m_SocketForwards.m_pListener)
				[HostResources.m_SocketForwards.m_pListener attachToSocketDevice: (VZVirtioSocketDevice *)pVirtualMachine.socketDevices.firstObject];

			TCBlockCapture<CStr> GuestAddress(HostResources.m_GuestAddress);

			NSApplication *pApplication = [NSApplication sharedApplication];
			[pApplication setActivationPolicy: NSApplicationActivationPolicyRegular];

			// The menu items provide the Close Window and Quit keyboard shortcuts.
			{
				NSMenu *pMainMenu = [[NSMenu alloc] init];
				NSMenuItem *pAppMenuItem = [[NSMenuItem alloc] init];
				[pMainMenu addItem: pAppMenuItem];

				NSMenu *pAppMenu = [[NSMenu alloc] init];
				[pAppMenu addItemWithTitle: @"Close Window" action: @selector(performClose:) keyEquivalent: @"w"];
				[pAppMenu addItemWithTitle: @"Quit" action: @selector(terminate:) keyEquivalent: @"q"];
				pAppMenuItem.submenu = pAppMenu;

				pApplication.mainMenu = pMainMenu;
			}

			MalterlibVirtualMachineWindowController *pController = [[MalterlibVirtualMachineWindowController alloc] init];
			pController->m_pVirtualMachine = pVirtualMachine;
			pController->m_bHostedSession = (_Flags & EVirtualMachineWindowFlag_Host) != EVirtualMachineWindowFlag_None;

			pApplication.delegate = pController;

			if (pController->m_bHostedSession)
				[pController installHostStopSignalHandlers];

			VZVirtualMachineView *pView = [[VZVirtualMachineView alloc] init];
			pView.virtualMachine = pVirtualMachine;
			if (@available(macOS 14.0, *))
				pView.automaticallyReconfiguresDisplay = true;

			NSWindow *pWindow =
				[
					[NSWindow alloc]
					initWithContentRect: NSMakeRect(0, 0, 1280, 800)
					styleMask: NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable
					backing: NSBackingStoreBuffered
					defer: NO
				]
			;
			pWindow.releasedWhenClosed = NO;
			pWindow.title = fg_ToNSString(_Title);
			pWindow.contentView = pView;
			pWindow.delegate = pController;
			pController->m_pWindow = pWindow;

			pVirtualMachine.delegate = pController;

			[pWindow center];
			[pWindow makeKeyAndOrderFront: nullptr];
			[pApplication activateIgnoringOtherApps: YES];

			__block CStr StartError;
			TCBlockCapture<NFunction::TCFunction<void (CStr const &_GuestAddress)>> OnRunning(_fOnRunning);
			void (^fStartCompletion)(NSError *_pStartError) = ^(NSError *_pStartError)
				{
					if (_pStartError)
					{
						StartError = "Failed to start virtual machine: {}"_f << fg_FromNSString([_pStartError localizedDescription]);
						[pController endSession];
					}
					else
					{
						if (OnRunning.m_Value)
							OnRunning.m_Value(GuestAddress.m_Value);

						[pController startDidFinish];
					}
				}
			;

			if (pStartOptions)
				[pVirtualMachine startWithOptions: pStartOptions completionHandler: fStartCompletion];
			else
				[pVirtualMachine startWithCompletionHandler: fStartCompletion];

			[pApplication run];

			pVirtualMachine.delegate = nullptr;
			pView.virtualMachine = nullptr;

			if (StartError)
				Error = fg_Move(StartError);
			else if (pController->m_pError)
				Error = "The virtual machine stopped with an error: {}"_f << fg_FromNSString(pController->m_pError);
		}

		return Error;
	}

	NConcurrency::TCFuture<void> fg_CreateMacOSVMImage_MacOS(CMacOSVMImageCreateParams _Params, NFunction::TCFunction<void (fp64 _Progress)> _fOnProgress)
	{
		if (!fg_IsVirtualizationAvailable_MacOS())
			co_return DMibErrorInstance("Virtualization is not available on this host");

		if (_Params.m_BundleDirectory.f_IsEmpty())
			co_return DMibErrorInstance("Specify a bundle directory for the image");

		if (_Params.m_RestoreImagePath.f_IsEmpty())
			co_return DMibErrorInstance("Specify a macOS restore image");

		CStr ConvertError = fg_CheckConvertible(_Params.m_BundleDirectory, "Bundle directory");
		if (ConvertError.f_IsEmpty())
			ConvertError = fg_CheckConvertible(_Params.m_RestoreImagePath, "Restore image path");
		if (!ConvertError.f_IsEmpty())
			co_return DMibErrorInstance(ConvertError);

		constexpr uint64 c_BytesPerMB = 1024ull * 1024ull;
		constexpr uint64 c_BytesPerGB = 1024ull * c_BytesPerMB;

		uint64 MemoryMB = _Params.m_MemoryMB ? _Params.m_MemoryMB : 8192;
		if (MemoryMB > TCLimitsInt<uint64>::mc_Max / c_BytesPerMB)
			co_return DMibErrorInstance("The requested memory size of {} MiB is too large"_f << MemoryMB);

		uint64 DiskSizeGB = _Params.m_DiskSizeGB ? _Params.m_DiskSizeGB : 64;
		if (DiskSizeGB > uint64(TCLimitsInt<off_t>::mc_Max) / c_BytesPerGB)
			co_return DMibErrorInstance("The requested disk size of {} GiB is too large"_f << DiskSizeGB);

		__block VZMacOSRestoreImage *pRestoreImage = nullptr;
		{
			NConcurrency::TCPromiseFuturePair<void> LoadPromise;

			TCBlockCapture<TCPromise<void>> Promise(LoadPromise.m_Promise);

			// The caller may run on a thread without an autorelease pool.
			@autoreleasepool
			{
				[
					VZMacOSRestoreImage
					loadFileURL: fg_ToFileURL(_Params.m_RestoreImagePath)
					completionHandler: ^(VZMacOSRestoreImage *_pImage, NSError *_pLoadError)
					{
						fg_SystemThreadInit();
						pRestoreImage = _pImage;

						if (_pLoadError)
						{
							Promise.m_Value.f_SetException
								(
									DMibErrorInstance("Failed to load restore image: {}"_f << fg_FromNSString([_pLoadError localizedDescription])).f_ExceptionPointer()
								)
							;
						}
						else
							Promise.m_Value.f_SetResult();
					}
				];
			}

			co_await fg_Move(LoadPromise.m_Future);
		}

		VZMacOSConfigurationRequirements *pRequirements = pRestoreImage.mostFeaturefulSupportedConfiguration;
		if (!pRequirements || !pRequirements.hardwareModel.supported)
			co_return DMibErrorInstance("The restore image is not supported for guests on this host");

		uint32 nCPUs = fg_Max(_Params.m_CPUCount ? _Params.m_CPUCount : 4u, uint32(pRequirements.minimumSupportedCPUCount));
		uint64 MemorySize = fg_Max(MemoryMB * c_BytesPerMB, uint64(pRequirements.minimumSupportedMemorySize));
		uint64 DiskSize = DiskSizeGB * c_BytesPerGB;

		struct CBundleResult
		{
			VZVirtualMachineConfiguration *m_pConfiguration = nullptr;
			NSData *m_pHardwareModelData = nullptr;
			NStr::CStr m_HardwareModelPath;
			NStr::CStr m_Error;
			CIncompleteBundle m_Incomplete;
		};

		CBundleResult BundleResult;
		{
			auto BlockingActorCheckout = fg_BlockingActor();

			BundleResult = co_await
				(
					g_Dispatch(BlockingActorCheckout) / [RequestedBundleDirectory = _Params.m_BundleDirectory, pRequirements, nCPUs, MemorySize, DiskSize]() -> CBundleResult
					{
						// Resolve .. before following symlinks so POSIX and Foundation use the same directory. The dispatch propagates a
						// failure to obtain the current directory for a relative path.
						CStr BundleDirectory = NFile::CFile::fs_GetExpandedPath(RequestedBundleDirectory);

						// Blocking actor threads have no autorelease pool.
						@autoreleasepool
						{
							CStr HardwareModelPath = BundleDirectory / "HardwareModel";
							CStr MachineIdentifierPath = BundleDirectory / "MachineIdentifier";
							CStr AuxiliaryStoragePath = BundleDirectory / "AuxiliaryStorage";
							CStr DiskPath = BundleDirectory / "Disk.img";
							CStr ResourceMinimumsPath = BundleDirectory / "ResourceMinimums";

							bool bHasHardwareModel = [[NSFileManager defaultManager] fileExistsAtPath: fg_ToNSString(HardwareModelPath)];
							for (auto &Path : {HardwareModelPath, MachineIdentifierPath, AuxiliaryStoragePath, DiskPath, ResourceMinimumsPath})
							{
								if (![[NSFileManager defaultManager] fileExistsAtPath: fg_ToNSString(Path)])
									continue;

								if (!bHasHardwareModel)
									return {.m_Error = "The bundle already contains {}. Installation may be incomplete"_f << Path};

								return {.m_Error = "The bundle already contains {}"_f << Path};
							}

							CIncompleteBundle Incomplete;
							CCreatedBundleFiles &CreatedFiles = Incomplete.m_Created;

							bool bDirectoryExisted = [[NSFileManager defaultManager] fileExistsAtPath: fg_ToNSString(BundleDirectory)];

							NSError *pError = nullptr;
							if (![[NSFileManager defaultManager] createDirectoryAtURL: fg_ToFileURL(BundleDirectory) withIntermediateDirectories: true attributes: nullptr error: &pError])
								return {.m_Error = "Failed to create bundle directory {}: {}"_f << BundleDirectory << fg_FromNSString([pError localizedDescription])};

							if (!bDirectoryExisted)
								CreatedFiles.m_Directory = BundleDirectory;

							// Create MachineIdentifier exclusively to claim the bundle before writing anything else. Write HardwareModel
							// only after installation succeeds so startup rejects an interrupted installation.
							VZMacMachineIdentifier *pMachineIdentifier = [[VZMacMachineIdentifier alloc] init];
							CStr WriteError = fg_CreateNewFile(MachineIdentifierPath, pMachineIdentifier.dataRepresentation, 0);
							if (!WriteError.f_IsEmpty())
								return {.m_Error = WriteError};

							CreatedFiles.m_Files.f_Insert(MachineIdentifierPath);

							// Save the minimum CPU count and memory size so later starts can honor them without the IPSW.
							NSNumber *pMinimumCPUCount = @(pRequirements.minimumSupportedCPUCount);
							NSNumber *pMinimumMemorySize = @(pRequirements.minimumSupportedMemorySize);
							NSDictionary *pResourceMinimums = @{@"MinimumCPUCount" : pMinimumCPUCount, @"MinimumMemorySize" : pMinimumMemorySize};
							NSData *pResourceMinimumsData =
								[
									NSPropertyListSerialization
									dataWithPropertyList: pResourceMinimums
									format: NSPropertyListXMLFormat_v1_0
									options: 0
									error: &pError
								]
							;
							if (!pResourceMinimumsData)
								return {.m_Error = "Failed to encode the minimum CPU count and memory size: {}"_f << fg_FromNSString([pError localizedDescription])};

							WriteError = fg_CreateNewFile(ResourceMinimumsPath, pResourceMinimumsData, 0);
							if (!WriteError.f_IsEmpty())
								return {.m_Error = WriteError};

							CreatedFiles.m_Files.f_Insert(ResourceMinimumsPath);

							VZMacAuxiliaryStorage *pAuxiliaryStorage =
								[
									[VZMacAuxiliaryStorage alloc]
									initCreatingStorageAtURL: fg_ToFileURL(AuxiliaryStoragePath)
									hardwareModel: pRequirements.hardwareModel
									options: 0
									error: &pError
								]
							;
							if (!pAuxiliaryStorage)
								return {.m_Error = "Failed to create auxiliary storage: {}"_f << fg_FromNSString([pError localizedDescription])};

							CreatedFiles.m_Files.f_Insert(AuxiliaryStoragePath);

							WriteError = fg_CreateNewFile(DiskPath, nullptr, DiskSize);
							if (!WriteError.f_IsEmpty())
								return {.m_Error = WriteError};

							CreatedFiles.m_Files.f_Insert(DiskPath);

							VZVirtualMachineConfiguration *pConfiguration = [[VZVirtualMachineConfiguration alloc] init];

							pConfiguration.CPUCount = nCPUs;
							pConfiguration.memorySize = MemorySize;

							{
								VZMacPlatformConfiguration *pPlatform = [[VZMacPlatformConfiguration alloc] init];
								pPlatform.hardwareModel = pRequirements.hardwareModel;
								pPlatform.machineIdentifier = pMachineIdentifier;
								pPlatform.auxiliaryStorage = pAuxiliaryStorage;

								pConfiguration.platform = pPlatform;
								pConfiguration.bootLoader = [[VZMacOSBootLoader alloc] init];
							}

							{
								VZDiskImageStorageDeviceAttachment *pDiskAttachment =
									[
										[VZDiskImageStorageDeviceAttachment alloc]
										initWithURL: fg_ToFileURL(DiskPath)
										readOnly: false
										error: &pError
									]
								;
								if (!pDiskAttachment)
									return {.m_Error = "Failed to attach {}: {}"_f << DiskPath << fg_FromNSString([pError localizedDescription])};

								pConfiguration.storageDevices = @[[[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment: pDiskAttachment]];
							}

							{
								VZVirtioNetworkDeviceConfiguration *pNetwork = [[VZVirtioNetworkDeviceConfiguration alloc] init];
								pNetwork.attachment = [[VZNATNetworkDeviceAttachment alloc] init];
								pConfiguration.networkDevices = @[pNetwork];
							}

							if (![pConfiguration validateWithError: &pError])
								return {.m_Error = "Invalid install configuration: {}"_f << fg_FromNSString([pError localizedDescription])};

							return
								{
									.m_pConfiguration = pConfiguration
									, .m_pHardwareModelData = pRequirements.hardwareModel.dataRepresentation
									, .m_HardwareModelPath = HardwareModelPath
									, .m_Incomplete = fg_Move(Incomplete)
								}
							;
						}
					}
				)
			;
		}

		if (!BundleResult.m_pConfiguration)
			co_return DMibErrorInstance(BundleResult.m_Error);

		VZVirtualMachineConfiguration *pConfiguration = BundleResult.m_pConfiguration;
		NSData *pHardwareModelData = BundleResult.m_pHardwareModelData;
		CStr HardwareModelPath = BundleResult.m_HardwareModelPath;

		dispatch_queue_t pQueue = dispatch_queue_create("com.malterlib.virtualization.install", DISPATCH_QUEUE_SERIAL);

		MalterlibVirtualMachineInstallation *pInstallation = [[MalterlibVirtualMachineInstallation alloc] init];
		dispatch_group_t pInstallGroup = dispatch_group_create();

		NConcurrency::TCPromiseFuturePair<void> InstallPromise;

		{
			TCBlockCapture<TCPromise<void>> Promise(InstallPromise.m_Promise);
			NSURL *pRestoreImageURL;
			@autoreleasepool
			{
				pRestoreImageURL = fg_ToFileURL(_Params.m_RestoreImagePath);
			}

			dispatch_group_enter(pInstallGroup);
			dispatch_async
				(
					pQueue
					, ^
					{
						fg_SystemThreadInit();

						pInstallation->m_pVirtualMachine = [[VZVirtualMachine alloc] initWithConfiguration: pConfiguration queue: pQueue];
						// The installer raises an exception if the restore image URL no longer points to a file on disk.
						pInstallation->m_pInstaller = [[VZMacOSInstaller alloc] initWithVirtualMachine: pInstallation->m_pVirtualMachine restoreImageURL: pRestoreImageURL];

						[
							pInstallation->m_pInstaller
							installWithCompletionHandler: ^(NSError *_pInstallError)
							{
								fg_SystemThreadInit();
								if (_pInstallError)
								{
									Promise.m_Value.f_SetException
										(
											DMibErrorInstance("Failed to install macOS: {}"_f << fg_FromNSString([_pInstallError localizedDescription])).f_ExceptionPointer()
										)
									;
								}
								else
								{
									CStr WriteError = fg_CreateNewFile(HardwareModelPath, pHardwareModelData, 0);
									if (!WriteError.f_IsEmpty())
										Promise.m_Value.f_SetException(DMibErrorInstance(WriteError).f_ExceptionPointer());
									else
									{
										pInstallation->m_bInstalled = true;
										Promise.m_Value.f_SetResult();
									}
								}

								dispatch_group_leave(pInstallGroup);
							}
						];
					}
				)
			;
		}

		// Cancellation is asynchronous. Keep the machine and bundle alive until the installer calls its completion handler.
		auto ReleaseInstallation = co_await fg_AsyncDestroy
			(
				[pInstallation, pInstallGroup, pQueue, CreatedFiles = BundleResult.m_Incomplete.f_Release()]() -> TCFuture<void>
				{
					MalterlibVirtualMachineInstallation *pLocalInstallation = pInstallation;
					dispatch_group_t pLocalInstallGroup = pInstallGroup;
					dispatch_queue_t pLocalQueue = pQueue;
					CCreatedBundleFiles LocalCreatedFiles = CreatedFiles;

					NConcurrency::TCPromiseFuturePair<void> ReleasedPromise;
					{
						TCBlockCapture<TCPromise<void>> Promise(ReleasedPromise.m_Promise);
						TCBlockCapture<CCreatedBundleFiles> IncompleteFiles(LocalCreatedFiles);
						dispatch_async
							(
								pLocalQueue
								, ^
								{
									fg_SystemThreadInit();

									[pLocalInstallation->m_pInstaller.progress cancel];
								}
							)
						;
						dispatch_group_notify
							(
								pLocalInstallGroup
								, pLocalQueue
								, ^
								{
									fg_SystemThreadInit();

									pLocalInstallation->m_pInstaller = nullptr;
									pLocalInstallation->m_pVirtualMachine = nullptr;

									if (!pLocalInstallation->m_bInstalled)
										IncompleteFiles.m_Value.f_Remove();

									Promise.m_Value.f_SetResult();
								}
							)
						;
					}

					co_await fg_Move(ReleasedPromise.m_Future);

					co_return {};
				}
			)
		;

		dispatch_source_t pProgressTimer = nullptr;
		if (_fOnProgress)
		{
			pProgressTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, pQueue);
			dispatch_source_set_timer(pProgressTimer, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), NSEC_PER_SEC, NSEC_PER_SEC / 10);

			TCBlockCapture<NFunction::TCFunction<void (fp64 _Progress)>> OnProgress(_fOnProgress);
			dispatch_source_set_event_handler
				(
					pProgressTimer
					, ^
					{
						fg_SystemThreadInit();

						if (pInstallation->m_pInstaller)
							OnProgress.m_Value(pInstallation->m_pInstaller.progress.fractionCompleted);
					}
				)
			;
			dispatch_resume(pProgressTimer);
		}

		// Normal completion waits for the last progress callback. On abort, asynchronous cleanup handles that wait.
		auto DrainProgress = co_await fg_AsyncDestroy
			(
				[pProgressTimer]() -> TCFuture<void>
				{
					dispatch_source_t pTimer = pProgressTimer;
					if (!pTimer)
						co_return {};

					// Cancelling the timer can return early. Its cancellation handler runs after any active callback finishes.
					NConcurrency::TCPromiseFuturePair<void> CancelledPromise;
					{
						TCBlockCapture<TCPromise<void>> Promise(CancelledPromise.m_Promise);
						dispatch_source_set_cancel_handler
							(
								pTimer
								, ^
								{
									fg_SystemThreadInit();

									Promise.m_Value.f_SetResult();
								}
							)
						;
					}

					dispatch_source_cancel(pTimer);
					co_await fg_Move(CancelledPromise.m_Future);

					co_return {};
				}
			)
		;

		auto Result = co_await fg_Move(InstallPromise.m_Future).f_Wrap();

		co_await fg_Move(DrainProgress);
		co_await fg_Move(ReleaseInstallation);

		if (!Result)
			co_return Result.f_GetException();

		co_return {};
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

	auto fg_RunVirtualMachineWindow_MacOS
		(
			CVirtualMachineConfig &&_Config
			, NStr::CStr const &_Title
			, EVirtualMachineWindowFlag _Flags
			, NFunction::TCFunction<void (NStr::CStr const &_GuestAddress)> const &_fOnRunning
		)
		-> NStr::CStr
	{
		return "Virtualization is not available on this host";
	}

	NConcurrency::TCFuture<void> fg_CreateMacOSVMImage_MacOS(CMacOSVMImageCreateParams _Params, NFunction::TCFunction<void (fp64 _Progress)> _fOnProgress)
	{
		co_return DMibErrorInstance("Virtualization is not available on this host");
	}
}

#endif
