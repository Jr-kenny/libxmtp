use futures::{FutureExt, Stream, StreamExt, TryStreamExt, future, stream as future_stream};
use process_welcome::ProcessWelcomeFuture;
use std::{collections::HashSet, sync::Arc};
use tokio::sync::{broadcast, oneshot};
use tokio_stream::wrappers::BroadcastStream;
use xmtp_api_d14n::protocol::{EnvelopeError, V3WelcomeMessageExtractor, WelcomeMessageExtractor};
use xmtp_api_d14n::stream;
use xmtp_proto::types::{GroupId, WelcomeMessage};

use tracing::instrument;
use xmtp_db::prelude::*;
use xmtp_proto::api_client::XmtpMlsStreams;

use process_welcome::ProcessWelcomeResult;
use stream_all::StreamAllMessages;
use stream_conversations::{StreamConversations, WelcomeOrGroup};

pub(crate) mod d14n_compat;
pub mod process_message;
pub mod process_welcome;
mod stream_all;
mod stream_conversations;
pub mod stream_messages;
pub(crate) mod watchdog;

use crate::messages::enrichment::EnrichMessageError;
#[cfg(any(test, feature = "test-utils"))]
use crate::subscriptions::stream_messages::stream_stats::{StreamStatsWrapper, StreamWithStats};

use crate::worker::device_sync::preference_sync::PreferenceUpdate;
use crate::{
    Client,
    context::XmtpSharedContext,
    groups::{GroupError, MlsGroup, mls_sync::GroupMessageProcessingError},
    messages::decoded_message::DecodedMessage,
    subscriptions::d14n_compat::{V3OrD14n, decode_welcome_message},
};
use thiserror::Error;
use xmtp_common::{ErrorCode, MaybeSend, RetryableError, StreamHandle, retryable};
use xmtp_db::{
    NotFound, StorageError,
    consent_record::{ConsentState, StoredConsentRecord},
    group::ConversationType,
    group_message::StoredGroupMessage,
};

pub(crate) type Result<T> = std::result::Result<T, SubscribeError>;

#[derive(Debug, Error)]
pub enum LocalEventError {
    #[error("Unable to send event: {0}")]
    Send(String),
}

impl RetryableError for LocalEventError {
    fn is_retryable(&self) -> bool {
        true
    }
}

/// Events local to this client
/// are broadcast across all senders/receivers of streams
#[derive(Debug, Clone)]
pub enum LocalEvents {
    // a new group was created
    NewGroup(GroupId),
    PreferencesChanged(Vec<PreferenceUpdate>),
    // a message was deleted (contains the decoded message that was deleted)
    MsgsDeleted(Vec<StoredGroupMessage>),
}

#[derive(Clone)]
pub enum SyncWorkerEvent {
    NewSyncGroupFromWelcome(Vec<u8>),
    NewSyncGroupMsg,
    // The sync worker will auto-sync these with other devices.
    SyncPreferences(Vec<PreferenceUpdate>),
    CycleHMAC,
    Tick,
}

impl std::fmt::Debug for SyncWorkerEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NewSyncGroupFromWelcome(arg0) => f
                .debug_tuple("NewSyncGroupFromWelcome")
                .field(&hex::encode(arg0))
                .finish(),
            Self::NewSyncGroupMsg => write!(f, "NewSyncGroupMsg"),
            Self::SyncPreferences(arg0) => f.debug_tuple("SyncPreferences").field(arg0).finish(),
            Self::CycleHMAC => write!(f, "CycleHMAC"),
            Self::Tick => write!(f, "Tick"),
        }
    }
}

impl LocalEvents {
    fn group_filter(self) -> Option<GroupId> {
        use LocalEvents::*;
        // this is just to protect against any future variants
        match self {
            NewGroup(c) => Some(c),
            _ => None,
        }
    }

    fn consent_filter(self) -> Option<Vec<StoredConsentRecord>> {
        match self {
            Self::PreferencesChanged(updates) => {
                let updates = updates
                    .into_iter()
                    .filter_map(|pu| match pu {
                        PreferenceUpdate::Consent(cr) => Some(cr),
                        _ => None,
                    })
                    .collect();
                Some(updates)
            }

            _ => None,
        }
    }

    fn preference_filter(self) -> Option<Vec<PreferenceUpdate>> {
        match self {
            Self::PreferencesChanged(updates) => Some(updates),
            _ => None,
        }
    }

    fn message_deletion_filter(self) -> Option<Vec<StoredGroupMessage>> {
        match self {
            Self::MsgsDeleted(msgs) => Some(msgs),
            _ => None,
        }
    }
}

pub(crate) trait StreamMessages {
    fn stream_consent_updates(self) -> impl Stream<Item = Result<Vec<StoredConsentRecord>>>;
    fn stream_preference_updates(self) -> impl Stream<Item = Result<Vec<PreferenceUpdate>>>;
    fn stream_message_deletions(self) -> impl Stream<Item = Result<DecodedMessage>>;
}

impl StreamMessages for broadcast::Receiver<LocalEvents> {
    #[instrument(level = "trace", skip_all)]
    fn stream_consent_updates(self) -> impl Stream<Item = Result<Vec<StoredConsentRecord>>> {
        BroadcastStream::new(self).filter_map(|event| async {
            xmtp_common::optify!(event, "Missed message due to event queue lag")
                .and_then(LocalEvents::consent_filter)
                .map(Result::Ok)
        })
    }

    #[instrument(level = "trace", skip_all)]
    fn stream_preference_updates(self) -> impl Stream<Item = Result<Vec<PreferenceUpdate>>> {
        BroadcastStream::new(self).filter_map(|event| async {
            xmtp_common::optify!(event, "Missed message due to event queue lag")
                .and_then(LocalEvents::preference_filter)
                .map(Result::Ok)
        })
    }

    #[instrument(level = "trace", skip_all)]
    fn stream_message_deletions(self) -> impl Stream<Item = Result<DecodedMessage>> {
        BroadcastStream::new(self)
            .filter_map(|event| async {
                xmtp_common::optify!(event, "Missed message due to event queue lag")
                    .and_then(LocalEvents::message_deletion_filter)
                    .map(futures::stream::iter)
            })
            .flatten()
            // let caller handle any potential decode failures
            // this should be rare since the message already in db
            .map(|m| DecodedMessage::try_from(m).map_err(Into::into))
    }
}

#[derive(thiserror::Error, Debug, ErrorCode)]
pub enum SubscribeError {
    /// Group error.
    ///
    /// Group operation failed during subscription. May be retryable.
    #[error(transparent)]
    Group(#[from] Box<GroupError>),
    /// Not found.
    ///
    /// Subscribed resource not found. Retryable.
    #[error(transparent)]
    NotFound(#[from] NotFound),
    /// Group message not found.
    ///
    /// Expected message missing from database. Retryable.
    // TODO: Add this to `NotFound`
    #[error("group message expected in database but is missing")]
    GroupMessageNotFound,
    /// Receive group error.
    ///
    /// Processing streamed group message failed. May be retryable.
    #[error("processing group message in stream: {0}")]
    ReceiveGroup(#[from] Box<GroupMessageProcessingError>),
    /// Storage error.
    ///
    /// Database operation failed. May be retryable.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// Decode error.
    ///
    /// Protobuf decoding failed. Not retryable.
    #[error(transparent)]
    Decode(#[from] prost::DecodeError),
    /// Message stream error.
    ///
    /// Message stream failed. Retryable.
    #[error(transparent)]
    MessageStream(#[from] stream_messages::MessageStreamError),
    /// Conversation stream error.
    ///
    /// Conversation stream failed. Retryable.
    #[error(transparent)]
    ConversationStream(#[from] stream_conversations::ConversationStreamError),
    /// API client error.
    ///
    /// Network request failed. Retryable.
    #[error(transparent)]
    ApiClient(#[from] xmtp_api::ApiError),
    /// Boxed error.
    ///
    /// Wrapped dynamic error. May be retryable.
    #[error("{0}")]
    BoxError(Box<dyn RetryableError>),
    /// Database connection error.
    ///
    /// Database connection failed. Retryable.
    #[error(transparent)]
    Db(#[from] xmtp_db::ConnectionError),
    /// Conversion error.
    ///
    /// Proto conversion failed. Not retryable.
    #[error(transparent)]
    Conversion(#[from] xmtp_proto::ConversionError),
    /// Envelope error.
    ///
    /// Decentralized API envelope error. May be retryable.
    #[error(transparent)]
    Envelope(#[from] xmtp_api_d14n::protocol::EnvelopeError),
    /// Enriched Message Error.
    #[error("error occured during subscription {0}")]
    Enriched(#[from] EnrichMessageError),
    /// Stream liveness watchdog tripped.
    ///
    /// No activity arrived within the idle timeout, so the stream was terminated to force
    /// a reconnect (resuming from the persisted cursor). Retryable.
    #[error("stream went stale: no activity within the idle timeout")]
    StreamStale,
}

impl SubscribeError {
    pub fn dyn_err(other: impl RetryableError + 'static) -> Self {
        SubscribeError::BoxError(Box::new(other) as _)
    }
}

impl From<GroupError> for SubscribeError {
    fn from(value: GroupError) -> Self {
        SubscribeError::Group(Box::new(value))
    }
}

impl From<GroupMessageProcessingError> for SubscribeError {
    fn from(value: GroupMessageProcessingError) -> Self {
        SubscribeError::ReceiveGroup(Box::new(value))
    }
}

impl RetryableError for SubscribeError {
    fn is_retryable(&self) -> bool {
        use SubscribeError::*;
        match self {
            Group(e) => retryable!(e),
            GroupMessageNotFound => true,
            ReceiveGroup(e) => retryable!(e),
            Storage(e) => retryable!(e),
            Decode(_) => false,
            NotFound(e) => retryable!(e),
            MessageStream(e) => retryable!(e),
            ConversationStream(e) => retryable!(e),
            ApiClient(e) => retryable!(e),
            BoxError(e) => retryable!(e),
            Db(c) => retryable!(c),
            Conversion(c) => retryable!(c),
            Envelope(c) => retryable!(c),
            Enriched(c) => retryable!(c),
            StreamStale => true,
        }
    }
}

impl crate::worker::NeedsDbReconnect for SubscribeError {
    /// Forwards a dropped-pool signal so the device-sync worker stops on
    /// disconnect. `BoxError` wraps an opaque error we can't introspect → `false`.
    fn needs_db_reconnect(&self) -> bool {
        use SubscribeError::*;
        match self {
            Group(e) => e.needs_db_reconnect(),
            Storage(e) => e.db_needs_connection(),
            Db(c) => c.db_needs_connection(),
            GroupMessageNotFound
            | ReceiveGroup(_)
            | Decode(_)
            | NotFound(_)
            | MessageStream(_)
            | ConversationStream(_)
            | ApiClient(_)
            | BoxError(_)
            | Conversion(_)
            | Envelope(_)
            | Enriched(_)
            | StreamStale => false,
        }
    }
}

impl<Context> Client<Context>
where
    Context: XmtpSharedContext + 'static,
{
    /// Async proxy for processing a streamed welcome message.
    /// Shouldn't be used unless for out-of-process utilities like Push Notifications.
    /// Pulls a new provider/database connection.
    pub async fn process_streamed_welcome_message(
        &self,
        envelope_bytes: Vec<u8>,
    ) -> Result<Vec<MlsGroup<Context>>> {
        let conn = self.context.db();
        let mut known_welcomes = HashSet::from_iter(conn.group_cursors()?);
        let welcome = decode_welcome_message(envelope_bytes.as_slice())?;
        let welcomes: Vec<_> = match welcome {
            V3OrD14n::D14n(envelope) => {
                let messages = vec![envelope];
                stream::try_extractor::<_, WelcomeMessageExtractor>(future_stream::once(
                    future::ready(Ok::<_, EnvelopeError>(messages)),
                ))
                .try_collect()
                .now_or_never()
                .expect("stream has no pending operations, created with one item")
            }
            V3OrD14n::V3(message) => {
                let s: Vec<WelcomeMessage> = stream::try_extractor::<_, V3WelcomeMessageExtractor>(
                    future_stream::iter(vec![Ok::<_, EnvelopeError>(vec![message])]),
                )
                .try_collect::<Vec<WelcomeMessage>>()
                .now_or_never()
                .expect("stream must not fail because it is statically created with one item")?
                .into_iter()
                .collect();
                Ok(s)
            }
        }?;

        let mut out = Vec::with_capacity(welcomes.len());
        for welcome in welcomes {
            let welcome_id = welcome.cursor;
            let future = ProcessWelcomeFuture::new(
                known_welcomes.clone(),
                self.context.clone(),
                WelcomeOrGroup::Welcome(welcome),
                None,
                false,
                None,
            )?;

            match future.process().await? {
                ProcessWelcomeResult::New { group, .. } => {
                    known_welcomes.insert(welcome_id);
                    out.push(group)
                }
                ProcessWelcomeResult::NewStored { group, .. } => {
                    known_welcomes.insert(welcome_id);
                    out.push(group)
                }
                ProcessWelcomeResult::IgnoreId { .. } | ProcessWelcomeResult::Ignore => {
                    known_welcomes.insert(welcome_id);
                    return Err(
                        stream_conversations::ConversationStreamError::InvalidConversationType
                            .into(),
                    );
                }
            }
        }
        Ok(out)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn stream_conversations(
        &self,
        conversation_type: Option<ConversationType>,
        include_duplicate_dms: bool,
    ) -> Result<impl Stream<Item = Result<MlsGroup<Context>>> + use<'_, Context>>
    where
        Context::ApiClient: XmtpMlsStreams,
    {
        StreamConversations::new(
            &self.context,
            conversation_type,
            include_duplicate_dms,
            None,
        )
        .await
    }

    /// Stream conversations but decouple the lifetime of 'self' from the stream.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn stream_conversations_owned(
        &self,
        conversation_type: Option<ConversationType>,
        include_duplicate_dms: bool,
    ) -> Result<impl Stream<Item = Result<MlsGroup<Context>>> + 'static>
    where
        Context::ApiClient: XmtpMlsStreams,
    {
        StreamConversations::new_owned(
            self.context.clone(),
            conversation_type,
            include_duplicate_dms,
            None,
        )
        .await
    }
}

impl<Context> Client<Context>
where
    Context: XmtpSharedContext + 'static,
    Context::ApiClient: XmtpMlsStreams + 'static,
    Context::MlsStorage: 'static,
{
    pub fn stream_conversations_with_callback(
        client: Arc<Client<Context>>,
        conversation_type: Option<ConversationType>,
        mut convo_callback: impl FnMut(Result<MlsGroup<Context>>) + MaybeSend + 'static,
        on_close: impl FnOnce() + MaybeSend + 'static,
        include_duplicate_dms: bool,
    ) -> impl StreamHandle<StreamOutput = Result<()>> {
        let (tx, rx) = oneshot::channel();

        xmtp_common::spawn(Some(rx), async move {
            let cancel = client.context.cancellation_token().clone();
            let mut ready = Some(tx);
            // Reconnect loop; see `stream_messages_with_callback` for the rationale.
            let result = loop {
                // When this attempt began; the reconnect throttle measures from here so a
                // long-lived stream reconnects immediately and only a tight loop is paced.
                let attempt_started = xmtp_common::time::Instant::now();
                let stream = match client
                    .stream_conversations(conversation_type, include_duplicate_dms)
                    .await
                {
                    Ok(stream) => stream,
                    Err(e) => {
                        // Before the first successful subscription, a creation failure is a
                        // startup failure: propagate it so the caller's setup errors out.
                        if ready.is_some() {
                            tracing::warn!("Failed to create conversation stream: {}", e);
                            break Err(e);
                        }
                        // After the stream has been healthy once, a creation failure during
                        // reconnect is a transient hiccup — back off and retry like a
                        // stale-trip rather than terminating. Cancellation still wins.
                        tracing::warn!("Failed to recreate conversation stream, will retry: {}", e);
                        tokio::select! {
                            _ = cancel.cancelled() => break Ok(()),
                            _ = watchdog::watchdog_reconnect_delay_since(attempt_started) => {}
                        }
                        continue;
                    }
                };
                let stream =
                    watchdog::WatchdogStream::new(stream, watchdog::watchdog_idle_timeout());
                futures::pin_mut!(stream);
                if let Some(tx) = ready.take() {
                    let _ = tx.send(());
                }

                let mut stale = false;
                let mut cancelled = false;
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => { cancelled = true; break; }
                        next = stream.next() => match next {
                            Some(convo) => {
                                if matches!(&convo, Err(SubscribeError::StreamStale)) {
                                    stale = true;
                                    break;
                                }
                                convo_callback(convo);
                            }
                            None => break,
                        }
                    }
                }

                // Reconnect only on a watchdog stale-trip; a clean end or cancellation
                // terminates the loop.
                if cancelled || !stale {
                    break Ok(());
                }
                tracing::debug!("`stream_conversations` went stale; reconnecting");
                // Known limitation: re-subscribing drops and recreates the
                // underlying `LocalEvents` broadcast receiver, which has no replay. Network
                // welcomes are caught up from the persisted cursor on the new subscription,
                // but a *locally* created group (`LocalEvents::NewGroup`) broadcast during
                // this reconnect window is not re-emitted by the stream. The impact is
                // bounded — the caller created that group and already holds it — so we
                // accept it here; a future phase that wraps the network sub below the
                // broadcast (rather than the whole stream) removes the gap.
                tokio::select! {
                    _ = cancel.cancelled() => break Ok(()),
                    _ = watchdog::watchdog_reconnect_delay_since(attempt_started) => {}
                }
            };
            tracing::debug!("`stream_conversations` stream ended, dropping stream");
            on_close();
            result
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn stream_all_messages(
        &self,
        conversation_type: Option<ConversationType>,
        consent_state: Option<Vec<ConsentState>>,
    ) -> Result<impl Stream<Item = Result<StoredGroupMessage>> + '_> {
        tracing::debug!(
            inbox_id = self.inbox_id(),
            installation_id = %self.context.installation_id(),
            conversation_type = ?conversation_type,
            "stream all messages"
        );

        StreamAllMessages::new(&self.context, conversation_type, consent_state).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn stream_all_messages_owned(
        &self,
        conversation_type: Option<ConversationType>,
        consent_state: Option<Vec<ConsentState>>,
    ) -> Result<impl Stream<Item = Result<StoredGroupMessage>> + 'static> {
        tracing::debug!(
            inbox_id = self.inbox_id(),
            installation_id = %self.context.installation_id(),
            conversation_type = ?conversation_type,
            "stream all messages"
        );

        StreamAllMessages::new_owned(self.context.clone(), conversation_type, consent_state).await
    }

    pub fn stream_all_messages_with_callback(
        context: Context,
        conversation_type: Option<ConversationType>,
        consent_state: Option<Vec<ConsentState>>,
        mut callback: impl FnMut(Result<StoredGroupMessage>) + MaybeSend + 'static,
        on_close: impl FnOnce() + MaybeSend + 'static,
    ) -> impl StreamHandle<StreamOutput = Result<()>> {
        let (tx, rx) = oneshot::channel();

        xmtp_common::spawn(Some(rx), async move {
            tracing::debug!("stream all messages with callback");
            let cancel = context.cancellation_token().clone();
            let mut ready = Some(tx);
            // Reconnect loop; see `stream_messages_with_callback` for the rationale.
            let result = loop {
                // When this attempt began; the reconnect throttle measures from here so a
                // long-lived stream reconnects immediately and only a tight loop is paced.
                let attempt_started = xmtp_common::time::Instant::now();
                let stream = match StreamAllMessages::new(
                    &context,
                    conversation_type,
                    consent_state.clone(),
                )
                .await
                {
                    Ok(stream) => stream,
                    Err(e) => {
                        // Before the first successful subscription, a creation failure is a
                        // startup failure: propagate it so the caller's setup errors out.
                        if ready.is_some() {
                            tracing::warn!("Failed to create message stream: {}", e);
                            break Err(e);
                        }
                        // After the stream has been healthy once, a creation failure during
                        // reconnect is a transient hiccup — back off and retry like a
                        // stale-trip rather than terminating. Cancellation still wins.
                        tracing::warn!("Failed to recreate message stream, will retry: {}", e);
                        tokio::select! {
                            _ = cancel.cancelled() => break Ok(()),
                            _ = watchdog::watchdog_reconnect_delay_since(attempt_started) => {}
                        }
                        continue;
                    }
                };
                let stream =
                    watchdog::WatchdogStream::new(stream, watchdog::watchdog_idle_timeout());
                futures::pin_mut!(stream);
                if let Some(tx) = ready.take() {
                    let _ = tx.send(());
                }

                let mut stale = false;
                let mut cancelled = false;
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => { cancelled = true; break; }
                        next = stream.next() => match next {
                            Some(message) => {
                                if matches!(&message, Err(SubscribeError::StreamStale)) {
                                    stale = true;
                                    break;
                                }
                                callback(message);
                            }
                            None => break,
                        }
                    }
                }

                // Reconnect only on a watchdog stale-trip; a clean end or cancellation
                // terminates the loop.
                if cancelled || !stale {
                    break Ok(());
                }
                tracing::debug!("`stream_all_messages` went stale; reconnecting");
                tokio::select! {
                    _ = cancel.cancelled() => break Ok(()),
                    _ = watchdog::watchdog_reconnect_delay_since(attempt_started) => {}
                }
            };
            tracing::debug!("`stream_all_messages` stream ended, dropping stream");
            on_close();
            result
        })
    }

    pub fn stream_consent_with_callback(
        client: Arc<Client<Context>>,
        mut callback: impl FnMut(Result<Vec<StoredConsentRecord>>) + MaybeSend + 'static,
        on_close: impl FnOnce() + MaybeSend + 'static,
    ) -> impl StreamHandle<StreamOutput = Result<()>> {
        let (tx, rx) = oneshot::channel();

        xmtp_common::spawn(Some(rx), async move {
            let cancel = client.context.cancellation_token().clone();
            let receiver = client.local_events.subscribe();
            let stream = receiver.stream_consent_updates();

            futures::pin_mut!(stream);
            let _ = tx.send(());
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    next = stream.next() => match next {
                        Some(message) => callback(message),
                        None => break,
                    }
                }
            }
            tracing::debug!("`stream_consent` stream ended, dropping stream");
            on_close();
            Ok::<_, SubscribeError>(())
        })
    }

    pub fn stream_preferences_with_callback(
        client: Arc<Client<Context>>,
        mut callback: impl FnMut(Result<Vec<PreferenceUpdate>>) + MaybeSend + 'static,
        on_close: impl FnOnce() + MaybeSend + 'static,
    ) -> impl StreamHandle<StreamOutput = Result<()>> {
        let (tx, rx) = oneshot::channel();

        xmtp_common::spawn(Some(rx), async move {
            let cancel = client.context.cancellation_token().clone();
            let receiver = client.local_events.subscribe();
            let stream = receiver.stream_preference_updates();

            futures::pin_mut!(stream);
            let _ = tx.send(());
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    next = stream.next() => match next {
                        Some(message) => callback(message),
                        None => break,
                    }
                }
            }
            tracing::debug!("`stream_preferences` stream ended, dropping stream");
            on_close();
            Ok::<_, SubscribeError>(())
        })
    }

    pub fn stream_message_deletions_with_callback(
        client: Arc<Client<Context>>,
        mut callback: impl FnMut(Result<DecodedMessage>) + MaybeSend + 'static,
        on_close: impl FnOnce() + MaybeSend + 'static,
    ) -> impl StreamHandle<StreamOutput = Result<()>> {
        let (tx, rx) = oneshot::channel();

        xmtp_common::spawn(Some(rx), async move {
            let cancel = client.context.cancellation_token().clone();
            let receiver = client.local_events.subscribe();
            let stream = receiver.stream_message_deletions();

            futures::pin_mut!(stream);
            let _ = tx.send(());
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    next = stream.next() => match next {
                        Some(message) => callback(message),
                        None => break,
                    }
                }
            }
            tracing::debug!("`stream_message_deletions` stream ended, dropping stream");
            on_close();
            Ok::<_, SubscribeError>(())
        })
    }
}

impl<Context> Client<Context>
where
    Context: XmtpSharedContext + 'static,
    Context::ApiClient: XmtpMlsStreams + 'static,
    Context::MlsStorage: 'static,
    <Context::ApiClient as XmtpMlsStreams>::GroupMessageStream: Unpin,
    <Context::ApiClient as XmtpMlsStreams>::WelcomeMessageStream: Unpin,
{
    #[tracing::instrument(level = "trace", skip_all)]
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn stream_all_messages_owned_with_stats(
        &self,
        conversation_type: Option<ConversationType>,
        consent_state: Option<Vec<ConsentState>>,
    ) -> Result<impl StreamWithStats<Item = Result<StoredGroupMessage>> + 'static> {
        tracing::debug!(
            inbox_id = self.inbox_id(),
            installation_id = %self.context.installation_id(),
            conversation_type = ?conversation_type,
            "stream all messages"
        );

        let stream =
            StreamAllMessages::new_owned(self.context.clone(), conversation_type, consent_state)
                .await?;

        Ok(StreamStatsWrapper::new(stream))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum StreamKind {
    All,
    Conversations,
    Messages,
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::context::XmtpSharedContext;
    use crate::tester;
    use xmtp_api_d14n::protocol::XmtpQuery;

    /// A macro for asserting that a stream yields a specific decrypted message.
    ///
    /// # Example
    /// ```rust
    /// assert_msg!(stream, b"first");
    /// ```
    #[macro_export]
    macro_rules! assert_msg {
        ($stream:expr, $expected:expr) => {
            let next = $stream
                .next()
                .await
                .unwrap()
                .inspect_err(|e| tracing::error!("{}", e.to_string()))
                .unwrap();

            assert_eq!(
                String::from_utf8_lossy(next.decrypted_message_bytes.as_slice()),
                String::from_utf8_lossy($expected.as_bytes())
            );
        };
    }

    /// A macro for asserting that a stream yields a specific decrypted message.
    ///
    /// # Example
    /// ```rust
    /// assert_msg!(stream, b"first");
    /// ```
    #[macro_export]
    macro_rules! assert_msg_exists {
        ($stream:expr) => {
            assert!(
                !$stream
                    .next()
                    .await
                    .unwrap()
                    .unwrap()
                    .decrypted_message_bytes
                    .is_empty()
            );
        };
    }

    #[cfg(not(feature = "d14n"))]
    #[xmtp_common::test(flavor = "multi_thread", worker_threads = 5, unwrap_try = true)]
    async fn test_process_streamed_welcome_message_v3() {
        use prost::Message;

        tester!(alix);
        tester!(bo);

        // Alix creates a group and adds Bo
        let alix_group = alix.create_group(None, None)?;
        alix_group.add_members(&[bo.inbox_id()]).await?;

        // Query the welcome message envelope using query_at
        let envelope = alix
            .context
            .api()
            .query_at(
                xmtp_proto::types::TopicKind::WelcomeMessagesV1
                    .create(bo.context.installation_id()),
                None,
            )
            .await?;

        // Get the welcome messages and encode the first one as V3 protobuf
        let welcomes = envelope.welcome_messages()?;
        assert!(!welcomes.is_empty(), "Should have at least one welcome");

        let welcome = &welcomes[0];
        let v1 = welcome.as_v1().expect("Should be a V1 welcome");

        // Manually construct the protobuf welcome message from V1 fields
        let mut envelope_bytes = Vec::new();
        let proto_welcome = xmtp_proto::xmtp::mls::api::v1::WelcomeMessage {
            version: Some(
                xmtp_proto::xmtp::mls::api::v1::welcome_message::Version::V1(
                    xmtp_proto::xmtp::mls::api::v1::welcome_message::V1 {
                        id: welcome.sequence_id(),
                        created_ns: welcome.timestamp() as u64,
                        installation_key: v1.installation_key.to_vec(),
                        data: v1.data.clone(),
                        hpke_public_key: v1.hpke_public_key.clone(),
                        wrapper_algorithm: v1.wrapper_algorithm as i32,
                        welcome_metadata: v1.welcome_metadata.clone(),
                    },
                ),
            ),
        };
        proto_welcome.encode(&mut envelope_bytes)?;

        // Process the streamed welcome message
        let groups = bo.process_streamed_welcome_message(envelope_bytes).await?;

        assert_eq!(groups.len(), 1, "Should have exactly one group");
    }

    #[cfg(feature = "d14n")]
    #[xmtp_common::test(flavor = "multi_thread", worker_threads = 5, unwrap_try = true)]
    async fn test_process_streamed_welcome_message_d14n() {
        use prost::Message;
        use xmtp_api_d14n::protocol::extractors::test_utils::TestEnvelopeBuilder;
        use xmtp_proto::types::TopicKind;

        tester!(alix);
        tester!(bo);

        // Alix creates a group and adds Bo
        let alix_group = alix.create_group(None, None)?;
        alix_group.add_members(&[bo.inbox_id()]).await?;

        // Query the welcome envelope using query_at for D14n format
        let envelope = alix
            .context
            .api()
            .query_at(
                TopicKind::WelcomeMessagesV1.create(bo.context.installation_id()),
                None,
            )
            .await?;

        let client_env = envelope
            .client_envelopes()?
            .into_iter()
            .next()
            .expect("expected at least one welcome envelope");
        let cursor = envelope
            .cursors()?
            .into_iter()
            .next()
            .expect("expected at least one welcome cursor");
        let envelope_bytes = TestEnvelopeBuilder::new()
            .with_cursor(cursor)
            .with_originator_ns(1_000_000)
            .with_client_envelope(client_env)
            .build()
            .encode_to_vec();

        // Process the streamed welcome message
        let groups = bo.process_streamed_welcome_message(envelope_bytes).await?;

        assert_eq!(groups.len(), 1, "Should have exactly one group");
    }
}
