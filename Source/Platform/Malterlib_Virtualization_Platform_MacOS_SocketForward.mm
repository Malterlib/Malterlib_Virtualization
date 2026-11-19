// Copyright © Unbroken AB
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "Malterlib_Virtualization_Platform_MacOS.h"
#include "../Malterlib_Virtualization_LogRateLimiter.h"

#include <Mib/Atomic/Atomic>
#include <Mib/Concurrency/LogError>
#include <Mib/Core/PlatformSpecific/PosixFork>
#include <Mib/File/File>
#include <Mib/Network/AsyncSocket>

#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

namespace NMib::NVirtualization::NPrivate
{
	using namespace NMib::NStr;

	namespace
	{
		void fg_CloseFile(int _File, ch8 const *_pDescription)
		{
			if (close(_File) != 0)
				DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to close {}: {}", _pDescription, strerror(errno));
		}

		// If fcntl fails, close _File and preserve the error from fcntl.
		bool fg_SetCloseOnExec(int _File)
		{
			if (fcntl(_File, F_SETFD, FD_CLOEXEC) == 0)
				return true;

			int Error = errno;
			fg_CloseFile(_File, "a socket");
			errno = Error;

			return false;
		}

		// The network module needs a nonblocking descriptor. On failure, the caller still owns _File and errno describes the error.
		bool fg_SetNonBlocking(int _File)
		{
			int Flags = fcntl(_File, F_GETFL);
			return Flags != -1 && fcntl(_File, F_SETFL, Flags | O_NONBLOCK) != -1;
		}

		// Larger buffers let the forwarder transfer more data per read. Forwarding can continue if the socket rejects the requested size.
		void fg_SetForwardBufferSizes(int _File)
		{
			int BufferSize = 1024 * 1024;
			if (setsockopt(_File, SOL_SOCKET, SO_SNDBUF, &BufferSize, sizeof(BufferSize)) != 0 || setsockopt(_File, SOL_SOCKET, SO_RCVBUF, &BufferSize, sizeof(BufferSize)) != 0)
				DMibLogWithCategory(Malterlib/Virtualization, Debug, "Failed to enlarge the buffers of a forwarded connection: {}", strerror(errno));
		}

		// A guest can trigger repeated connection errors, so limit how often the host logs these warnings.
		void fg_LogGuestConnectionWarning(CLogRateLimiter &_Limiter, CStr const &_Message)
		{
			uint32 nSuppressed = 0;
			if (!_Limiter.f_ShouldLog(fp64(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) / 1'000'000'000.0, nSuppressed))
				return;

			if (nSuppressed)
				DMibLogWithCategory(Malterlib/Virtualization, Warning, "{} ({} more refused or failed guest connections were not logged)", _Message, nSuppressed);
			else
				DMibLogWithCategory(Malterlib/Virtualization, Warning, "{}", _Message);
		}

		struct CDirectoryLock
		{
			CDirectoryLock() = default;
			CDirectoryLock(CDirectoryLock &&_Other);
			~CDirectoryLock();

			CDirectoryLock &operator = (CDirectoryLock &&_Other);

			int m_File = -1;
		};

		CDirectoryLock::CDirectoryLock(CDirectoryLock &&_Other)
			: m_File(fg_Exchange(_Other.m_File, -1))
		{
		}

		CDirectoryLock::~CDirectoryLock()
		{
			if (m_File >= 0)
				fg_CloseFile(m_File, "the forwarder socket directory");
		}

		CDirectoryLock &CDirectoryLock::operator = (CDirectoryLock &&_Other)
		{
			if (this != &_Other)
			{
				if (m_File >= 0)
					fg_CloseFile(m_File, "the forwarder socket directory");

				m_File = fg_Exchange(_Other.m_File, -1);
			}

			return *this;
		}

		// Take an exclusive lock on the directory so cooperating processes cannot replace a socket while another process removes it. Wait
		// for any current holder and throw if locking fails.
		CDirectoryLock fg_LockSocketDirectory(CStr const &_SocketPath)
		{
			CStr Directory = NFile::CFile::fs_GetPath(_SocketPath);
			if (Directory.f_IsEmpty())
				Directory = ".";

			CDirectoryLock Lock;
			Lock.m_File = open(Directory.f_GetStr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
			if (Lock.m_File < 0)
				DMibError("Failed to open the directory of '{}': {}"_f << _SocketPath << strerror(errno));

			while (flock(Lock.m_File, LOCK_EX) != 0)
			{
				if (errno != EINTR)
					DMibError("Failed to lock the directory of '{}': {}"_f << _SocketPath << strerror(errno));
			}

			return Lock;
		}
	}

	// Hold the fork lock while creating the sockets and setting FD_CLOEXEC. Process launches that take this lock wait until both
	// descriptors will close on exec. On failure, close any descriptors created here and preserve errno.
	bool fg_CreateSocketPair(int _Domain, int _Type, int (&o_Files)[2])
	{
		DMibLock(NMib::NPlatform::fg_ForkLock());

		if (socketpair(_Domain, _Type, 0, o_Files) != 0)
			return false;

		if (!fg_SetCloseOnExec(o_Files[0]))
		{
			int Error = errno;
			fg_CloseFile(o_Files[1], "a socket");
			errno = Error;

			return false;
		}

		if (!fg_SetCloseOnExec(o_Files[1]))
		{
			int Error = errno;
			fg_CloseFile(o_Files[0], "a socket");
			errno = Error;

			return false;
		}

		return true;
	}

	// The fragment size controls the receive buffer.
	constexpr umint gc_ForwardFragmentBytes = 64 * 1024;
	constexpr umint gc_ForwardMaxUnhandledReceiveBytes = 2 * 1024 * 1024;
	constexpr umint gc_ForwardMaxMessageBytes = 4 * gc_ForwardFragmentBytes;
	constexpr fp64 gc_ForwardCloseLingerSeconds = 10.0;

	// Keep each receive callback pending until the other socket finishes sending. Pending bytes count toward the receive limit, so a slow
	// reader eventually slows the sender. Sends have no deadline and a stalled peer can keep a forwarding slot occupied.
	// A close on either socket ends forwarding in both directions. The forwarder does not support independent half-closes.
	struct CForwardedConnection : public NConcurrency::CActor
	{
		NConcurrency::TCFuture<void> f_Run(NNetwork::CAsyncSocketNewClientConnection _ConnectionA, NNetwork::CAsyncSocketNewClientConnection _ConnectionB);
		NConcurrency::TCFuture<void> f_Close();

		// Use the same worker pool as the socket actors for receive callbacks.
		static constexpr NConcurrency::EPriority mc_Priority = NNetwork::CAsyncSocketActor::mc_Priority;

	private:
		struct CPendingSend
		{
			NContainer::CSharedByteVector m_Data;
			NConcurrency::TCPromise<void> m_Sent;
			umint m_iTo = 0;
		};

		auto fp_Callbacks(umint _iFrom) -> NNetwork::CAsyncSocketCallbacks;
		void fp_SetClosed();
		void fp_DeliveryQueued();
		void fp_SendPending();

		NConcurrency::TCActorInterface<NNetwork::CAsyncSocketActor> mp_Sockets[2];
		NContainer::TCVector<CPendingSend> mp_PendingSends;                   // Data can arrive on the first socket before the second socket is ready.
		NContainer::TCVector<NConcurrency::TCPromise<void>> mp_QueuedWaiters; // Close waits for pending deliveries to queue their sends or give up.
		NContainer::TCVector<NConcurrency::TCPromise<void>> mp_CloseWaiters;  // Concurrent callers wait for the last asynchronous close to finish.
		NContainer::TCVector<NConcurrency::TCPromise<void>> mp_AcceptWaiters; // A close during setup waits for both accepts to finish or for setup to fail.
		NConcurrency::TCPromiseFuturePair<void> mp_Closed;
		umint mp_nQueuingDeliveries = 0;
		umint mp_nCloses = 0;
		bool mp_bAccepting = false;
		bool mp_bReady = false;
		bool mp_bClosing = false;
	};

	// The listener on the machine queue and the forwarding actor share this state.
	struct CHostSocketForwardShared
	{
		NContainer::TCMap<uint32, CStr> m_Forwards;   // The listener and actor read this map without locking. Keep it immutable.
		CLogRateLimiter m_GuestConnectionWarnings;
		NAtomic::TCAtomic<uint32> m_nConnections = 0; // The count includes connections still being established or closed.
		uint32 m_MaxConnections = 0;                  // All ports on this machine share the limit.
	};

	// Each slot releases its reservation on destruction.
	struct CHostSocketForwardSlot
	{
		CHostSocketForwardSlot(NStorage::TCSharedPointer<CHostSocketForwardShared> const &_pShared);
		CHostSocketForwardSlot(CHostSocketForwardSlot &&_Other);
		~CHostSocketForwardSlot();

		NStorage::TCSharedPointer<CHostSocketForwardShared> m_pShared;
	};

	struct CHostSocketForwardActor : public NConcurrency::CActor
	{
		CHostSocketForwardActor(NStorage::TCSharedPointer<CHostSocketForwardShared> const &_pShared);
		~CHostSocketForwardActor();

		NConcurrency::TCFuture<void> f_Forward(uint32 _Port, NNetwork::CInheritedSocketHandle _GuestConnection, CHostSocketForwardSlot _Slot);

	protected:
		NConcurrency::TCFuture<void> fp_Destroy() override;

	private:
		NContainer::TCMap<umint, NConcurrency::TCActor<CForwardedConnection>> mp_Connections;
		NStorage::TCSharedPointer<CHostSocketForwardShared> mp_pShared;
		umint mp_iNextConnection = 0;
	};

	NConcurrency::TCActor<NNetwork::CAsyncSocketClientActor> fg_CreateForwardSocketClient(NConcurrency::CIoLoopBinding const &_Binding)
	{
		NConcurrency::TCActor<NNetwork::CAsyncSocketClientActor> Client = NConcurrency::fg_ConstructActor<NNetwork::CAsyncSocketClientActor>();

		DMibLogWarningOrDiscardResult
			(
				Client.f_Bind<&NNetwork::CAsyncSocketClientActor::f_SetDefaultIoLoopBinding>(_Binding)
				, "Malterlib/Virtualization"
				, "Failed to configure the forwarded connections"
			)
		;

		// Disable socket timeouts so the peers determine the connection lifetime.
		DMibLogWarningOrDiscardResult
			(
				Client.f_Bind<&NNetwork::CAsyncSocketClientActor::f_SetDefaultTimeout>(0.0)
				, "Malterlib/Virtualization"
				, "Failed to configure the forwarded connections"
			)
		;
		DMibLogWarningOrDiscardResult
			(
				Client.f_Bind<&NNetwork::CAsyncSocketClientActor::f_SetDefaultFragmentationSize>(fg_TempCopy(gc_ForwardFragmentBytes))
				, "Malterlib/Virtualization"
				, "Failed to configure the forwarded connections"
			)
		;
		DMibLogWarningOrDiscardResult
			(
				Client.f_Bind<&NNetwork::CAsyncSocketClientActor::f_SetDefaultMaxMessageSize>(fg_TempCopy(gc_ForwardMaxMessageBytes))
				, "Malterlib/Virtualization"
				, "Failed to configure the forwarded connections"
			)
		;

		return Client;
	}

	struct CForwardedConnectionSetup
	{
		NConcurrency::TCActor<NNetwork::CAsyncSocketClientActor> m_SocketClient;
		NConcurrency::TCActor<CForwardedConnection> m_Connection;
	};

	CForwardedConnectionSetup fg_CreateForwardedConnection()
	{
		auto &Manager = NConcurrency::fg_ConcurrencyManager();
		NConcurrency::CIoLoopBinding Binding = Manager.f_PickIoLoopBinding(CForwardedConnection::mc_Priority);

		CForwardedConnectionSetup Setup;
		Setup.m_SocketClient = fg_CreateForwardSocketClient(Binding);
		Setup.m_Connection = Manager.f_ConstructActor(fg_Construct<CForwardedConnection>());
		if (Binding)
			Setup.m_Connection->f_SetInitialQueue(Binding.m_iQueue);

		return Setup;
	}

	// Accepting the first socket can trigger receive callbacks before the second accept completes.
	NConcurrency::TCFuture<void> CForwardedConnection::f_Run(NNetwork::CAsyncSocketNewClientConnection _ConnectionA, NNetwork::CAsyncSocketNewClientConnection _ConnectionB)
	{
		{
			mp_bAccepting = true;
			auto Accepted = g_OnScopeExit / [this]
				{
					mp_bAccepting = false;
					auto AcceptWaiters = fg_Move(mp_AcceptWaiters);
					for (auto &Waiter : AcceptWaiters)
						Waiter.f_SetResult();
				}
			;

			mp_Sockets[0] = co_await _ConnectionA.f_Accept(fp_Callbacks(0));
			mp_Sockets[1] = co_await _ConnectionB.f_Accept(fp_Callbacks(1));
		}

		mp_bReady = true;
		fp_SendPending();

		if (!mp_bClosing)
			co_await fg_Move(mp_Closed.m_Future);

		co_await f_Close();

		co_return {};
	}

	auto CForwardedConnection::fp_Callbacks(umint _iFrom) -> NNetwork::CAsyncSocketCallbacks
	{
		NNetwork::CAsyncSocketCallbacks Callbacks;
		Callbacks.m_nMaxUnhandledReceiveBytes = gc_ForwardMaxUnhandledReceiveBytes;
		Callbacks.m_fOnReceiveData = NConcurrency::g_ActorFunctor / [this, _iFrom](NContainer::CSharedByteVector _Data) -> NConcurrency::TCFuture<void>
			{
				// Count each delivery until it queues a send or gives up. Waiting for the send to finish before starting close could block shutdown on a slow
				// peer.
				++mp_nQueuingDeliveries;
				auto DeliveryQueued = g_OnScopeExit / [this]
					{
						fp_DeliveryQueued();
					}
				;

				NConcurrency::TCFuture<void> SendFuture;
				if (!mp_bReady && !mp_bClosing)
				{
					// Save early deliveries in arrival order so later data cannot overtake them.
					NConcurrency::TCPromiseFuturePair<void> Sent;
					mp_PendingSends.f_Insert(CPendingSend{.m_Data = fg_Move(_Data), .m_Sent = fg_Move(Sent.m_Promise), .m_iTo = _iFrom ^ 1});
					DeliveryQueued.f_Clear();
					SendFuture = fg_Move(Sent.m_Future);
				}
				else
				{
					auto &To = mp_Sockets[_iFrom ^ 1];
					if (!To)
						co_return {};

					SendFuture = To(&NNetwork::CAsyncSocketActor::f_SendData, fg_Move(_Data), uint32(0)).f_Call();
					DeliveryQueued.f_Clear();
					fp_DeliveryQueued();
				}

				auto SendResult = co_await fg_Move(SendFuture).f_Wrap();
				if (!SendResult)
					fp_SetClosed();

				co_return {};
			}
		;
		Callbacks.m_fOnClose = NConcurrency::g_ActorFunctor / [this]
			(NNetwork::EAsyncSocketStatus _Reason, CStr _Message, NNetwork::EAsyncSocketCloseOrigin _Origin) -> NConcurrency::TCFuture<void>
			{
				fp_SetClosed();
				co_return {};
			}
		;

		return Callbacks;
	}

	void CForwardedConnection::fp_DeliveryQueued()
	{
		if (--mp_nQueuingDeliveries)
			return;

		auto QueuedWaiters = fg_Move(mp_QueuedWaiters);
		for (auto &Waiter : QueuedWaiters)
			Waiter.f_SetResult();
	}

	// Queue early deliveries in arrival order. If setup failed before the destination socket was ready, release the waiting callback without sending.
	void CForwardedConnection::fp_SendPending()
	{
		auto PendingSends = fg_Move(mp_PendingSends);
		for (auto &Pending : PendingSends)
		{
			auto &To = mp_Sockets[Pending.m_iTo];
			if (To)
				To(&NNetwork::CAsyncSocketActor::f_SendData, fg_Move(Pending.m_Data), uint32(0)).f_Call() > fg_Move(Pending.m_Sent);
			else
				Pending.m_Sent.f_SetResult();
		}

		for (umint iPending = 0; iPending < PendingSends.f_GetLen(); ++iPending)
			fp_DeliveryQueued();
	}

	void CForwardedConnection::fp_SetClosed()
	{
		if (!mp_Closed.m_Promise.f_IsSet())
			mp_Closed.m_Promise.f_SetResult();
	}

	// Wait for setup and pending deliveries before moving the sockets out. Concurrent callers wait for the last close to finish so
	// teardown cannot return while another call is draining queued sends. The linger timeout applies to socket shutdown, after setup.
	NConcurrency::TCFuture<void> CForwardedConnection::f_Close()
	{
		++mp_nCloses;
		mp_bClosing = true;
		fp_SetClosed();

		if (mp_bAccepting)
		{
			NConcurrency::TCPromiseFuturePair<void> Accepted;
			mp_AcceptWaiters.f_Insert(fg_Move(Accepted.m_Promise));
			co_await fg_Move(Accepted.m_Future);
		}

		fp_SendPending();

		if (mp_nQueuingDeliveries)
		{
			NConcurrency::TCPromiseFuturePair<void> Queued;
			mp_QueuedWaiters.f_Insert(fg_Move(Queued.m_Promise));
			co_await fg_Move(Queued.m_Future);
		}

		// Only one caller takes ownership of each socket. Keep both sockets alive until the asynchronous closes complete.
		NConcurrency::TCActorInterface<NNetwork::CAsyncSocketActor> Sockets[2] = {fg_Move(mp_Sockets[0]), fg_Move(mp_Sockets[1])};
		for (auto &Socket : mp_Sockets)
			Socket.f_Clear();

		NConcurrency::TCFutureVector<NNetwork::CAsyncSocketActor::CCloseInfo> Closes;
		for (auto &Socket : Sockets)
		{
			if (Socket)
			{
				Socket(&NNetwork::CAsyncSocketActor::f_CloseWithLinger, NNetwork::EAsyncSocketStatus_NormalClosure, CStr("The forwarded connection closed"), gc_ForwardCloseLingerSeconds)
					> Closes
				;
			}
		}

		auto CloseResults = co_await fg_AllDoneWrapped(Closes);
		for (auto &CloseResult : CloseResults)
		{
			if (!CloseResult)
				DMibLogWithCategory(Malterlib/Virtualization, Debug, "Closing a forwarded connection: {}", CloseResult.f_GetExceptionStr());
		}

		if (--mp_nCloses)
		{
			NConcurrency::TCPromiseFuturePair<void> Closed;
			mp_CloseWaiters.f_Insert(fg_Move(Closed.m_Promise));
			co_await fg_Move(Closed.m_Future);

			co_return {};
		}

		auto CloseWaiters = fg_Move(mp_CloseWaiters);
		for (auto &Waiter : CloseWaiters)
			Waiter.f_SetResult();

		co_return {};
	}

	// The listener has already counted this slot in m_nConnections.
	CHostSocketForwardSlot::CHostSocketForwardSlot(NStorage::TCSharedPointer<CHostSocketForwardShared> const &_pShared)
		: m_pShared(_pShared)
	{
	}

	CHostSocketForwardSlot::CHostSocketForwardSlot(CHostSocketForwardSlot &&_Other)
		: m_pShared(fg_Move(_Other.m_pShared))
	{
	}

	CHostSocketForwardSlot::~CHostSocketForwardSlot()
	{
		if (m_pShared)
			m_pShared->m_nConnections.f_FetchSub(1);
	}

	CHostSocketForwardActor::CHostSocketForwardActor(NStorage::TCSharedPointer<CHostSocketForwardShared> const &_pShared)
		: mp_pShared(_pShared)
	{
	}

	CHostSocketForwardActor::~CHostSocketForwardActor() = default;

	// Keep _Slot alive through setup and teardown so both count toward the connection limit.
	NConcurrency::TCFuture<void> CHostSocketForwardActor::f_Forward(uint32 _Port, NNetwork::CInheritedSocketHandle _GuestConnection, CHostSocketForwardSlot _Slot)
	{
		auto CheckDestroy = co_await f_CheckDestroyedOnResume();

		auto *pPath = mp_pShared->m_Forwards.f_FindEqual(_Port);
		if (!pPath)
			co_return DMibErrorInstance("Port {} is not forwarded"_f << _Port);

		CStr Path = *pPath;

		auto Setup = fg_CreateForwardedConnection();

		// The socket actor defers delivery until f_Run accepts the connection. Once data is pending, the next receive check pauses reads
		// while the host connection is being established.
		auto GuestConnection = co_await Setup.m_SocketClient(&NNetwork::CAsyncSocketClientActor::f_AdoptConnection, fg_Move(_GuestConnection), nullptr).f_Wrap();
		if (!GuestConnection)
		{
			fg_LogGuestConnectionWarning(mp_pShared->m_GuestConnectionWarnings, "Failed to prepare a guest connection on port {}: {}"_f << _Port << GuestConnection.f_GetExceptionStr());
			co_return {};
		}

		auto HostConnection = co_await Setup.m_SocketClient(&NNetwork::CAsyncSocketClientActor::f_Connect, "UNIX:" + Path, CStr(), NNetwork::ENetAddressType_None, uint16(0), nullptr)
			.f_Wrap()
		;
		if (!HostConnection)
		{
			fg_LogGuestConnectionWarning(mp_pShared->m_GuestConnectionWarnings, "Failed to forward a guest connection to '{}': {}"_f << Path << HostConnection.f_GetExceptionStr());
			co_return {};
		}

		umint iConnection = mp_iNextConnection++;
		auto Connection = mp_Connections[iConnection] = Setup.m_Connection;

		auto RemoveConnection = g_OnScopeExit / [this, iConnection]
			{
				mp_Connections.f_Remove(iConnection);
			}
		;

		auto RunResult = co_await Connection(&CForwardedConnection::f_Run, fg_Move(*GuestConnection), fg_Move(*HostConnection)).f_Wrap();
		if (!RunResult)
			DMibLogWithCategory(Malterlib/Virtualization, Debug, "Forwarding a guest connection to '{}': {}", Path, RunResult.f_GetExceptionStr());

		co_await fg_Move(Connection).f_Destroy().f_Wrap() > NConcurrency::fg_LogError("Malterlib/Virtualization", "Failed to destroy a forwarded guest connection");

		co_return {};
	}

	NConcurrency::TCFuture<void> CHostSocketForwardActor::fp_Destroy()
	{
		NConcurrency::TCFutureVector<void> Closes;
		for (auto &Connection : mp_Connections)
			Connection(&CForwardedConnection::f_Close) > Closes;

		mp_Connections.f_Clear();

		co_await fg_AllDone(Closes).f_Wrap() > NConcurrency::fg_LogError("Malterlib/Virtualization", "Failed to close the forwarded guest connections");

		co_return {};
	}
}

@interface MalterlibHostSocketForwardListener ()

- (instancetype)initWithShared: (NMib::NStorage::TCSharedPointer<NMib::NVirtualization::NPrivate::CHostSocketForwardShared> const &)_pShared
	actor: (NMib::NConcurrency::TCActor<NMib::NVirtualization::NPrivate::CHostSocketForwardActor> const &)_Actor;

@end

@implementation MalterlibHostSocketForwardListener
{
	NMib::NStorage::TCSharedPointer<NMib::NVirtualization::NPrivate::CHostSocketForwardShared> m_pShared;
	NMib::NConcurrency::TCWeakActor<NMib::NVirtualization::NPrivate::CHostSocketForwardActor> m_Actor;
	NSMutableArray<VZVirtioSocketListener *> *m_pListeners; // Retain one listener per forwarded port.
}

- (instancetype)initWithShared: (NMib::NStorage::TCSharedPointer<NMib::NVirtualization::NPrivate::CHostSocketForwardShared> const &)_pShared
	actor: (NMib::NConcurrency::TCActor<NMib::NVirtualization::NPrivate::CHostSocketForwardActor> const &)_Actor
{
	self = [super init];
	if (self)
	{
		m_pShared = _pShared;
		m_Actor = _Actor;
		m_pListeners = [[NSMutableArray alloc] init];
	}

	return self;
}

// Virtualization.framework may release the listener on its own threads. Initialize the thread before destroying Malterlib members.
- (void)dealloc
{
	NMib::fg_SystemThreadInit();
}

// Call on the machine queue that owns _pDevice.
- (void)attachToSocketDevice: (VZVirtioSocketDevice *)_pDevice
{
	for (auto &Path : m_pShared->m_Forwards)
	{
		VZVirtioSocketListener *pListener = [[VZVirtioSocketListener alloc] init];
		pListener.delegate = self;
		[_pDevice setSocketListener: pListener forPort: m_pShared->m_Forwards.fs_GetKey(Path)];
		[m_pListeners addObject: pListener];
	}
}

- (BOOL)listener: (VZVirtioSocketListener *)_pListener shouldAcceptNewConnection: (VZVirtioSocketConnection *)_pConnection fromSocketDevice: (VZVirtioSocketDevice *)_pDevice
{
	using namespace NMib::NVirtualization::NPrivate;

	NMib::fg_SystemThreadInit();

	uint32 Port = _pConnection.destinationPort;
	auto &Shared = *m_pShared;
	if (!Shared.m_Forwards.f_FindEqual(Port))
		return NO;

	auto Actor = m_Actor.f_Lock();
	if (!Actor)
		return NO;

	if (Shared.m_nConnections.f_FetchAdd(1) >= Shared.m_MaxConnections)
	{
		Shared.m_nConnections.f_FetchSub(1);
		fg_LogGuestConnectionWarning
			(
				Shared.m_GuestConnectionWarnings
				, "Refused a guest connection to port {} because all {} forwarding slots are in use"_f << Port << Shared.m_MaxConnections
			)
		;
		return NO;
	}

	CHostSocketForwardSlot Slot(m_pShared);

	// Duplicate the descriptor because releasing VZVirtioSocketConnection closes the original.
	int VirtioFile = fcntl(_pConnection.fileDescriptor, F_DUPFD_CLOEXEC, 0);
	if (VirtioFile < 0)
	{
		DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to prepare a guest connection on port {}: {}", Port, strerror(errno));
		return NO;
	}

	NMib::NNetwork::CInheritedSocketHandle VirtioConnection((void *)umint(VirtioFile));

	fg_SetForwardBufferSizes(VirtioFile);

	if (!fg_SetNonBlocking(VirtioFile))
	{
		DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to prepare a guest connection on port {}: {}", Port, strerror(errno));
		return NO;
	}

	// Return from the delegate on the machine queue without waiting for the host Unix socket to connect.
	DMibLogWarningOrDiscardResult
		(
			Actor.f_Bind<&CHostSocketForwardActor::f_Forward>(NMib::fg_TempCopy(Port), NMib::fg_Move(VirtioConnection), NMib::fg_Move(Slot))
			, "Malterlib/Virtualization"
			, "Failed to forward a guest connection"
		)
	;

	return YES;
}

@end

namespace NMib::NVirtualization::NPrivate
{
	// All virtio ports share the limit of _MaxConnections, including connections still being established or closed.
	auto fg_CreateHostSocketForwards(NContainer::TCMap<uint32, CStr> &&_Forwards, uint32 _MaxConnections) -> CHostSocketForwards
	{
		NStorage::TCSharedPointer<CHostSocketForwardShared> pShared = fg_Construct();
		pShared->m_Forwards = fg_Move(_Forwards);
		pShared->m_MaxConnections = _MaxConnections;

		NConcurrency::TCActor<CHostSocketForwardActor> Actor = NConcurrency::fg_ConstructActor<CHostSocketForwardActor>(pShared);

		CHostSocketForwards Forwards;
		Forwards.m_pListener = [[MalterlibHostSocketForwardListener alloc] initWithShared: pShared actor: Actor];
		Forwards.m_Actor = fg_Move(Actor);

		return Forwards;
	}
}

namespace NMib::NVirtualization
{
	using namespace NMib::NStr;
	using namespace NPrivate;

	struct CGuestHostSocketForwarder::CInternal
	{
		NStr::CStr m_SocketPath;
		NStorage::TCUniquePointer<NNetwork::CSocket> m_pListenSocket;
		NContainer::TCMap<umint, NConcurrency::TCActor<CForwardedConnection>> m_Connections;
		umint m_iNextConnection = 0;
		uint32 m_HostPort = 0;
	};

	CGuestHostSocketForwarder::CGuestHostSocketForwarder(CStr const &_SocketPath, uint32 _HostPort)
		: mp_pInternal(fg_Construct())
	{
		mp_pInternal->m_SocketPath = _SocketPath;
		mp_pInternal->m_HostPort = _HostPort;
	}

	CGuestHostSocketForwarder::~CGuestHostSocketForwarder() = default;

	// Listen on the guest Unix socket at _SocketPath and forward connections to virtio port _HostPort on the host. Startup may block on
	// the directory lock. It replaces an existing socket and throws if it cannot listen.
	// Use a directory whose entries untrusted users cannot change. Mode 0666 allows any guest process that can traverse the directory to
	// connect. The host service must authenticate its clients.
	// Destroying the actor closes active connections and attempts to remove the socket. If bind recorded the socket's device and inode,
	// both must still match before removal.
	auto CGuestHostSocketForwarder::fs_Start(CStr const &_SocketPath, uint32 _HostPort) -> NConcurrency::TCActor<CGuestHostSocketForwarder>
	{
		if (_SocketPath.f_IsEmpty() || _SocketPath.f_GetLen() >= sizeof(sockaddr_un::sun_path))
			DMibError("Socket path '{}' is empty or too long"_f << _SocketPath);

		NNetwork::CNetAddress Address = NNetwork::CSocket::fs_ResolveAddress("UNIX(0666):" + _SocketPath);

		NConcurrency::TCActor<CGuestHostSocketForwarder> Forwarder = NConcurrency::fg_ConstructActor<CGuestHostSocketForwarder>(_SocketPath, _HostPort);
		NStorage::TCUniquePointer<NNetwork::CSocket> pListenSocket = fg_Construct();

		{
			CDirectoryLock Lock = fg_LockSocketDirectory(_SocketPath);

			struct stat PathStat = {};
			if (lstat(_SocketPath.f_GetStr(), &PathStat) == 0 && !S_ISSOCK(PathStat.st_mode))
				DMibError("'{}' exists and is not a socket"_f << _SocketPath);

			pListenSocket->f_Listen
				(
					Address
					, [WeakForwarder = Forwarder.f_Weak()](NNetwork::ENetTCPState _StateAdded)
					{
						if (auto Forwarder = WeakForwarder.f_Lock())
						{
							DMibLogWarningOrDiscardResult
								(
									Forwarder.f_Bind<&CGuestHostSocketForwarder::fp_Accept>()
									, "Malterlib/Virtualization"
									, "Failed to accept a connection to forward to the host"
								)
							;
						}
					}
					, NNetwork::ENetFlag_None
				)
			;
		}

		DMibLogWarningOrDiscardResult
			(
				Forwarder.f_Bind<&CGuestHostSocketForwarder::fp_SetListenSocket>(fg_Move(pListenSocket))
				, "Malterlib/Virtualization"
				, "Failed to pass the listening socket to the forwarder"
			)
		;

		return Forwarder;
	}

	void CGuestHostSocketForwarder::fp_SetListenSocket(NStorage::TCUniquePointer<NNetwork::CSocket> _pListenSocket)
	{
		mp_pInternal->m_pListenSocket = fg_Move(_pListenSocket);
		fp_Accept();
	}

	void CGuestHostSocketForwarder::fp_Accept()
	{
		auto &Internal = *mp_pInternal;
		if (!Internal.m_pListenSocket || f_IsDestroyed())
			return;

		for (;;)
		{
			NNetwork::CSocket Connection;
			try
			{
				Connection.f_Accept
					(
						Internal.m_pListenSocket.f_Get()
						, [](NNetwork::ENetTCPState _StateAdded)
						{
						}
					)
				;
			}
			catch ([[maybe_unused]] NException::CException const &_Exception)
			{
				DMibLogWithCategory(Malterlib/Virtualization, Error, "Failed to accept a connection to forward to the host: {}", _Exception);
				return;
			}

			if (!Connection.f_IsValid())
				return;

			// Wait for the socket to leave its original I/O loop before registering the descriptor with the new socket actor.
			NConcurrency::TCPromiseFuturePair<NNetwork::CInheritedSocketHandle> Accepted;
			Connection.f_GiveUpForInheritAsync
				(
					[Promise = fg_Move(Accepted.m_Promise)](void *_pSocketHandle) mutable
					{
						fg_SetForwardBufferSizes(int(umint(_pSocketHandle)));

						Promise.f_SetResult(NNetwork::CInheritedSocketHandle(_pSocketHandle));
					}
				)
			;

			fp_Forward(fg_Move(Accepted.m_Future)) > NConcurrency::fg_LogError("Malterlib/Virtualization", "Failed to forward a connection to the host");
		}
	}

	NConcurrency::TCFuture<void> CGuestHostSocketForwarder::fp_Forward(NConcurrency::TCFuture<NNetwork::CInheritedSocketHandle> _AcceptedConnection)
	{
		auto CheckDestroy = co_await f_CheckDestroyedOnResume();

		NNetwork::CInheritedSocketHandle AcceptedHandle = co_await fg_Move(_AcceptedConnection);

		auto Setup = fg_CreateForwardedConnection();

		uint32 HostPort = mp_pInternal->m_HostPort;
		NNetwork::CNetAddress HostAddress(NNetwork::CNetAddressVSock{.m_ContextID = NNetwork::CNetAddressVSock::mc_ContextID_Host, .m_Port = HostPort});

		// Keep the default buffer sizes on the guest's virtio socket. Requesting a 1 MiB send buffer can fail with ENOBUFS.
		auto VirtioConnection = co_await Setup.m_SocketClient(&NNetwork::CAsyncSocketClientActor::f_ConnectAddress, fg_Move(HostAddress), NNetwork::CNetAddress(), nullptr, CStr()).f_Wrap();
		if (!VirtioConnection)
		{
			DMibLogWithCategory(Malterlib/Virtualization, Warning, "Failed to connect to host virtio port {}: {}", HostPort, VirtioConnection.f_GetExceptionStr());
			co_return {};
		}

		auto AcceptedConnection = co_await Setup.m_SocketClient(&NNetwork::CAsyncSocketClientActor::f_AdoptConnection, fg_Move(AcceptedHandle), nullptr).f_Wrap();
		if (!AcceptedConnection)
		{
			DMibLogWithCategory(Malterlib/Virtualization, Warning, "Failed to prepare the guest connection for forwarding: {}", AcceptedConnection.f_GetExceptionStr());
			co_return {};
		}

		auto &Internal = *mp_pInternal;

		umint iConnection = Internal.m_iNextConnection++;
		auto Connection = Internal.m_Connections[iConnection] = Setup.m_Connection;

		auto RemoveConnection = g_OnScopeExit / [this, iConnection]
			{
				mp_pInternal->m_Connections.f_Remove(iConnection);
			}
		;

		auto RunResult = co_await Connection(&CForwardedConnection::f_Run, fg_Move(*AcceptedConnection), fg_Move(*VirtioConnection)).f_Wrap();
		if (!RunResult)
			DMibLogWithCategory(Malterlib/Virtualization, Debug, "Forwarding a connection to the host: {}", RunResult.f_GetExceptionStr());

		co_await fg_Move(Connection).f_Destroy().f_Wrap() > NConcurrency::fg_LogError("Malterlib/Virtualization", "Failed to destroy a forwarded connection");

		co_return {};
	}

	// Hold the directory lock across the identity check and unlink so another forwarder cannot replace the socket between them. If locking
	// fails, close the socket anyway. The identity check still applies when bind recorded the device and inode.
	NConcurrency::TCFuture<void> CGuestHostSocketForwarder::fp_Destroy()
	{
		auto &Internal = *mp_pInternal;

		NConcurrency::TCFutureVector<void> Closes;
		for (auto &Connection : Internal.m_Connections)
			Connection(&CForwardedConnection::f_Close) > Closes;

		Internal.m_Connections.f_Clear();

		if (Internal.m_pListenSocket)
		{
			NConcurrency::TCPromiseFuturePair<void> Closed;
			{
				auto BlockingActorCheckout = NConcurrency::fg_BlockingActor();
				auto Lock = co_await
					(
						NConcurrency::g_Dispatch(BlockingActorCheckout) / [SocketPath = Internal.m_SocketPath]() -> CDirectoryLock
						{
							return fg_LockSocketDirectory(SocketPath);
						}
					)
					.f_Wrap()
				;

				if (!Lock)
					DMibLogWithCategory(Malterlib/Virtualization, Warning, "Removing the forwarder socket without the directory lock: {}", Lock.f_GetExceptionStr());

				// Keep the lock through the path check and any unlink at the start of close.
				auto pListenSocket = fg_Move(Internal.m_pListenSocket);
				pListenSocket->f_CloseAsync
					(
						[Promise = fg_Move(Closed.m_Promise)]() mutable
						{
							Promise.f_SetResult();
						}
					)
				;
			}

			co_await fg_Move(Closed.m_Future);
		}

		co_await fg_AllDone(Closes).f_Wrap() > NConcurrency::fg_LogError("Malterlib/Virtualization", "Failed to close the connections forwarded to the host");

		co_return {};
	}
}
