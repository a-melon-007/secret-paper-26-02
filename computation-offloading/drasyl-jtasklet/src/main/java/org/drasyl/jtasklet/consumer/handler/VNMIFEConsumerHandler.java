package org.drasyl.jtasklet.consumer.handler;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.util.concurrent.ScheduledFuture;
import org.drasyl.channel.DrasylChannel;
import org.drasyl.channel.DrasylServerChannel;
import org.drasyl.handler.PeersRttHandler.PeersRttReport;
import org.drasyl.handler.discovery.AddPathAndSuperPeerEvent;
import org.drasyl.handler.discovery.RemoveSuperPeerAndPathEvent;
import org.drasyl.identity.DrasylAddress;
import org.drasyl.identity.Identity;
import org.drasyl.identity.IdentityPublicKey;
import org.drasyl.jtasklet.consumer.ConsumerLoggableRecord;
import org.drasyl.jtasklet.event.ConnectionClosed;
import org.drasyl.jtasklet.event.ConnectionEstablished;
import org.drasyl.jtasklet.event.ConnectionEvent;
import org.drasyl.jtasklet.event.ConnectionFailed;
import org.drasyl.jtasklet.event.MessageReceived;
import org.drasyl.jtasklet.event.NodeOffline;
import org.drasyl.jtasklet.event.NodeOnline;
import org.drasyl.jtasklet.event.TaskletEvent;
import org.drasyl.jtasklet.message.KeyGenRequest;
import org.drasyl.jtasklet.message.KeyGenResponse;
import org.drasyl.jtasklet.message.AggregationRequest;
import org.drasyl.jtasklet.message.AggregationResponse;
import org.drasyl.jtasklet.message.AnalystResponse;
import org.drasyl.jtasklet.message.CommitmentUpload;
import org.drasyl.jtasklet.message.ResourceRequest;
import org.drasyl.jtasklet.message.ResourceResponse;
import org.drasyl.jtasklet.message.RttReport;
import org.drasyl.jtasklet.message.TaskFailed;
import org.drasyl.jtasklet.message.TaskOffloaded;
import org.drasyl.jtasklet.message.TaskResultReceived;
import org.drasyl.jtasklet.message.TaskletMessage;
import org.drasyl.jtasklet.message.VNMIFEOffloadTask;
import org.drasyl.jtasklet.provider.runtime.VNMIFERuntimeEnvironment;
import org.drasyl.jtasklet.util.CsvLogger;
import org.drasyl.jtasklet.vnmife.VNMIFETaskPayload;
import org.drasyl.jtasklet.vnmife.VNMIFEEncryptionArtifacts;
import org.drasyl.jtasklet.vnmife.VNMIFEQuery;
import org.drasyl.jtasklet.vnmife.VNMIFEVerificationEnvelope;
import org.drasyl.util.logging.Logger;
import org.drasyl.util.logging.LoggerFactory;

import java.io.PrintStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static io.netty.channel.ChannelFutureListener.FIRE_EXCEPTION_ON_FAILURE;
import static java.util.Objects.requireNonNull;
import static java.util.concurrent.TimeUnit.MILLISECONDS;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.BROKER_CONNECTION_ISSUED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.CLOSED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.KEY_REQUESTED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.KEY_REQUESTING;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.ONLINE;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.PROVIDER_CONNECTION_CLOSED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.PROVIDER_CONNECTION_ESTABLISHED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.PROVIDER_CONNECTION_FAILED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.PROVIDER_CONNECTION_ISSUED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.READY;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.RESOURCE_REQUESTED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.RESOURCE_REQUESTING;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.RESULT_RECEIVED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.STARTED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.TASK_OFFLOADED;
import static org.drasyl.jtasklet.consumer.handler.VNMIFEConsumerHandler.State.TASK_OFFLOADING;
import static org.drasyl.util.Preconditions.requireNonNegative;
import static org.drasyl.util.Preconditions.requirePositive;

public class VNMIFEConsumerHandler extends ChannelInboundHandlerAdapter {
    private static final Logger LOG = LoggerFactory.getLogger(VNMIFEConsumerHandler.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final int RESOURCE_REQUEST_TIMEOUT = 10_000;
    private static final int OFFLOAD_TASK_TIMEOUT = 60_000;
    private static final int RETRY_INTERVAL = 1;
    private static final int STATUS_LOG_INTERVAL = 5_000;
    private final CsvLogger logger;
    private State state = STARTED;
    private final PrintStream out;
    private final IdentityPublicKey broker;
    private final IdentityPublicKey aggregator;
    private final Set<DrasylAddress> superPeers = new HashSet<>();
    private String token;
    private DrasylChannel brokerChannel;
    private DrasylChannel aggregatorChannel;
    private boolean aggregatorConnected;
    private IdentityPublicKey provider;
    private DrasylChannel providerChannel;
    private final String source;
    private final Object[] input;
    private final VNMIFETaskPayload payload;
    private final Path clientKeyDir;
    private int remainingCycles;
    private final List<String> tags;
    private final int priority;
    private final VNMIFERuntimeEnvironment runtimeEnvironment;
    private final List<String> clientIds;
    private String session;
    private String ciphertexts;
    private String commitments;
    private VNMIFEQuery query;
    private String queryDigest;
    private boolean queryPending;
    private AnalystResponse analystResponse;
    private AggregationResponse aggregationResponse;
    private ConsumerLoggableRecord taskRecord;
    private ScheduledFuture<?> timeoutGuard;
    private ScheduledFuture<?> statusGuard;
    private boolean waitingForResourceLogged;
    private boolean waitingForResourceDetailsLogged;

    public VNMIFEConsumerHandler(final PrintStream out,
                                 final Identity identity,
                                 final IdentityPublicKey broker,
                                 final IdentityPublicKey aggregator,
                                 final String source,
                                 final Object[] input,
                                 final VNMIFETaskPayload payload,
                                 final Path clientKeyDir,
                                 final int remainingCycles,
                                 final List<String> tags,
                                 final int priority) {
        this.out = requireNonNull(out);
        requireNonNull(identity);
        this.broker = requireNonNull(broker);
        this.aggregator = requireNonNull(aggregator);
        this.source = requireNonNull(source);
        this.input = requireNonNull(input);
        this.payload = requireNonNull(payload);
        this.clientKeyDir = requireNonNull(clientKeyDir);
        this.remainingCycles = requirePositive(remainingCycles);
        this.tags = requireNonNull(tags);
        this.priority = requireNonNegative(priority);
        this.runtimeEnvironment = new VNMIFERuntimeEnvironment();
        this.clientIds = payload.clientIds(identity.getAddress().toString());
        logger = new CsvLogger("consumer-" + identity.getAddress().toString().substring(0, 8) + ".csv");
    }

    @Override
    public void channelActive(final ChannelHandlerContext ctx) {
        ctx.fireChannelActive();
        LOG.info("[{}] Start Consumer {}.", state, ctx.channel().localAddress());
    }

    @Override
    public void channelInactive(final ChannelHandlerContext ctx) {
        cancelStatusGuard();
        ctx.fireChannelInactive();
    }

    @Override
    public void userEventTriggered(final ChannelHandlerContext ctx, final Object evt) {
        if (evt instanceof AddPathAndSuperPeerEvent) {
            if (superPeers.add(((AddPathAndSuperPeerEvent) evt).getAddress()) && superPeers.size() == 1) {
                ctx.pipeline().fireUserEventTriggered(new NodeOnline());
            }
        }
        else if (evt instanceof RemoveSuperPeerAndPathEvent) {
            if (superPeers.remove(((RemoveSuperPeerAndPathEvent) evt).getAddress()) && superPeers.isEmpty()) {
                ctx.pipeline().fireUserEventTriggered(new NodeOffline());
            }
        }
        else if (state != STARTED && state != ONLINE && state != BROKER_CONNECTION_ISSUED && state != CLOSED && brokerChannel != null && evt instanceof PeersRttReport) {
            LOG.debug("[{}] Got RTT report {}. Redirect to Broker {}", state, evt, broker);
            brokerChannel.writeAndFlush(new RttReport((PeersRttReport) evt)).addListener((ChannelFutureListener) future -> {
                if (!future.isSuccess()) {
                    LOG.info("[{}] Unable to send RTT report {} to Broker {}:", state, evt, broker, future.cause());
                }
            });
        }
        else if (evt instanceof TaskletEvent) {
            if (state != ONLINE && evt instanceof NodeOnline) {
                state = ONLINE;
                LOG.info("[{}] Consumer online!", state);

                state = BROKER_CONNECTION_ISSUED;
                LOG.info("[{}] Connect to Broker {}.", state, broker);
                brokerChannel = new DrasylChannel((DrasylServerChannel) ctx.channel(), broker);
                ctx.pipeline().fireChannelRead(brokerChannel);

                LOG.info("[{}] Connect to Aggregator {}.", state, aggregator);
                aggregatorChannel = new DrasylChannel((DrasylServerChannel) ctx.channel(), aggregator);
                ctx.pipeline().fireChannelRead(aggregatorChannel);
            }
            else if (evt instanceof ConnectionEvent) {
                connectionChanged(ctx, (ConnectionEvent) evt);
            }
            else if (evt instanceof MessageReceived) {
                messageReceived(ctx, ((MessageReceived<?>) evt).channel(), ((MessageReceived<?>) evt).msg());
            }
        }

        ctx.fireUserEventTriggered(evt);
    }

    private void connectionChanged(final ChannelHandlerContext ctx, final ConnectionEvent evt) {
        final DrasylAddress sender = evt.sender();

        if (sender.equals(aggregator)) {
            if (evt instanceof ConnectionEstablished) {
                aggregatorConnected = true;
                LOG.info("[{}] Connection to Aggregator {} established.", state, aggregator);
                if (state == PROVIDER_CONNECTION_ESTABLISHED) {
                    offloadTask(ctx);
                }
            }
            else if (state != CLOSED && (evt instanceof ConnectionFailed || evt instanceof ConnectionClosed)) {
                aggregatorConnected = false;
                state = CLOSED;
                LOG.info("[{}] Required Aggregator {} is unavailable. Shutdown Consumer.", state, aggregator);
                if (queryPending && token != null) {
                    queryPending = false;
                    if (timeoutGuard != null) {
                        timeoutGuard.cancel(false);
                        timeoutGuard = null;
                    }
                    cancelStatusGuard();
                    brokerChannel.writeAndFlush(new TaskFailed(token)).addListener(future -> ctx.channel().close());
                }
                else {
                    ctx.channel().close();
                }
            }
        }
        else if (sender.equals(broker)) {
            if (state == BROKER_CONNECTION_ISSUED && evt instanceof ConnectionEstablished) {
                state = READY;
                LOG.info("[{}] Connection to Broker {} established.", state, broker);
                requestKey(ctx);
            }
            else if (state == BROKER_CONNECTION_ISSUED && evt instanceof ConnectionFailed) {
                state = CLOSED;
                LOG.info("[{}] Failed to connect to Broker {}. Shutdown Consumer.", state, broker, ((ConnectionFailed) evt).cause());
                ctx.channel().close();
            }
            else if (state != CLOSED && evt instanceof ConnectionClosed) {
                state = CLOSED;
                LOG.info("[{}] Broker {} closed connection. Shutdown Consumer.", state, broker);
                ctx.channel().close();
            }
        }
        else if (sender.equals(provider)) {
            if (state == PROVIDER_CONNECTION_ISSUED && evt instanceof ConnectionEstablished) {
                state = PROVIDER_CONNECTION_ESTABLISHED;
                LOG.info("[{}] Connection to Provider {} established.", state, provider);
                offloadTask(ctx);
            }
            else if (state == PROVIDER_CONNECTION_ISSUED && evt instanceof ConnectionFailed) {
                state = PROVIDER_CONNECTION_FAILED;
                final TaskFailed taskFailed = new TaskFailed(token);
                LOG.info("[{}] Failed to connect to Provider {}. Inform Broker.", state, provider, ((ConnectionFailed) evt).cause());

                provider = null;
                providerChannel = null;
                if (timeoutGuard != null) {
                    timeoutGuard.cancel(false);
                    timeoutGuard = null;
                }

                brokerChannel.writeAndFlush(taskFailed).addListener((ChannelFutureListener) future -> {
                    LOG.info("[{}] Broker {} informed. Now retry.", state, broker, taskFailed);
                    state = READY;
                    requestResource(ctx);
                });
            }
            else if (state == TASK_OFFLOADED && evt instanceof ConnectionClosed && analystResponse != null) {
                LOG.info("[{}] Analyst {} closed after returning its signed response; wait for Aggregator {}.", state, provider, aggregator);
                provider = null;
                providerChannel = null;
            }
            else if (state == TASK_OFFLOADED && evt instanceof ConnectionClosed) {
                state = PROVIDER_CONNECTION_CLOSED;
                final TaskFailed taskFailed = new TaskFailed(token);
                LOG.info("[{}] Provider {} closed connection. Inform Broker {}.", state, provider, taskFailed);

                provider = null;
                providerChannel = null;
                if (timeoutGuard != null) {
                    timeoutGuard.cancel(false);
                    timeoutGuard = null;
                }

                brokerChannel.writeAndFlush(taskFailed).addListener((ChannelFutureListener) future -> {
                    LOG.info("[{}] Broker {} informed. Now retry.", state, broker, taskFailed);
                    state = READY;
                    requestResource(ctx);
                });
            }
        }
    }

    private void messageReceived(final ChannelHandlerContext ctx,
                                 final DrasylChannel channel,
                                 final TaskletMessage msg) {
        final DrasylAddress sender = (DrasylAddress) channel.remoteAddress();

        if (sender.equals(broker)) {
            if (state == KEY_REQUESTED && msg instanceof KeyGenResponse) {
                gotKeyGenResponse(ctx, msg, sender);
            }
            else if (state == RESOURCE_REQUESTED && msg instanceof ResourceResponse) {
                gotResourceResponse(ctx, msg, sender);
            }
        }
        else if (sender.equals(aggregator)) {
            if ((state == TASK_OFFLOADING || state == TASK_OFFLOADED) && msg instanceof AggregationResponse) {
                final AggregationResponse response = (AggregationResponse) msg;
                if (!queryPending || !queryDigest.equals(response.getQueryDigest()) || aggregationResponse != null) {
                    LOG.info("[{}] Ignore stale, unbound, or duplicate Aggregator response for query {}.", state, query.getQid());
                    return;
                }
                aggregationResponse = response;
                LOG.info("[{}] Got signed aggregation response for query {} from Aggregator {}.", state, query.getQid(), sender);
                verifyIfComplete(ctx);
            }
        }
        else if (sender.equals(provider)) {
            if ((state == TASK_OFFLOADING || state == TASK_OFFLOADED) && msg instanceof AnalystResponse) {
                final AnalystResponse response = (AnalystResponse) msg;
                if (!queryPending || !queryDigest.equals(response.getQueryDigest()) || analystResponse != null) {
                    LOG.info("[{}] Ignore stale, unbound, or duplicate Analyst response for query {}.", state, query.getQid());
                    return;
                }
                analystResponse = response;
                LOG.info("[{}] Got signed analyst response for query {} from Analyst {}.", state, query.getQid(), sender);
                verifyIfComplete(ctx);
            }
        }
    }

    private void requestKey(final ChannelHandlerContext ctx) {
        session = "run-" + UUID.randomUUID();
        final Map<String, String> storedKeys = loadStoredClientKeys();
        if (storedKeys.size() == clientIds.size()) {
            LOG.info("[{}] Reuse {} stored client keys from {}.", state, storedKeys.size(), clientKeyDir);
            encryptAndRequestResource(ctx, storedKeys, Integer.MAX_VALUE, Integer.MAX_VALUE);
            return;
        }

        state = KEY_REQUESTING;
        final KeyGenRequest request = new KeyGenRequest(clientIds, payload.getVecLen());
        LOG.info("[{}] Request encryption key at Broker {}.", state, broker);
        brokerChannel.writeAndFlush(request).addListener((ChannelFutureListener) future -> {
            if (future.isSuccess()) {
                state = KEY_REQUESTED;
                LOG.info("[{}] Request {} at Broker {} arrived!", state, request, broker);
            }
            else {
                state = CLOSED;
                LOG.info("[{}] Failed to sent request {} to Broker {}. Shutdown Consumer.", state, request, broker, future.cause());
                ctx.channel().close();
            }
        });

        if (timeoutGuard != null) {
            timeoutGuard.cancel(false);
            timeoutGuard = null;
        }
        timeoutGuard = ctx.executor().schedule(() -> {
            timeoutGuard = null;
            if (state == KEY_REQUESTING || state == KEY_REQUESTED) {
                state = CLOSED;
                LOG.info("[{}] Broker {} has not responded to our key request {} within {}ms. Shutdown Consumer.", state, broker, request, RESOURCE_REQUEST_TIMEOUT);
                ctx.channel().close();
            }
        }, RESOURCE_REQUEST_TIMEOUT, MILLISECONDS);
    }

    private void gotKeyGenResponse(final ChannelHandlerContext ctx,
                                   final TaskletMessage msg,
                                   final DrasylAddress sender) {
        LOG.info("[{}] Got key response {} from Broker {}.", state, msg, sender);
        if (timeoutGuard != null) {
            timeoutGuard.cancel(false);
            timeoutGuard = null;
        }
        final KeyGenResponse response = (KeyGenResponse) msg;
        final Map<String, String> clientKeys = response.getClientKeys();
        storeClientKeys(clientKeys);
        encryptAndRequestResource(ctx, clientKeys, response.getBoundX(), response.getBoundY());
    }

    private void encryptAndRequestResource(final ChannelHandlerContext ctx,
                                           final Map<String, String> clientKeys,
                                           final int boundX,
                                           final int boundY) {
        payload.validateAgainstBounds(boundX, boundY);

        try {
            ciphertexts = null;
            commitments = null;
            for (int i = 0; i < clientIds.size(); i++) {
                final VNMIFEEncryptionArtifacts artifacts = runtimeEnvironment.encryptWithCommitments(
                        clientKeys.get(clientIds.get(i)),
                        clientIds,
                        session,
                        payload.getX().get(i),
                        ciphertexts,
                        commitments);
                ciphertexts = artifacts.getCiphertexts();
                commitments = artifacts.getCommitments();
            }
        }
        catch (final RuntimeException e) {
            state = CLOSED;
            LOG.info("[{}] Failed to encrypt x payload using keys from Broker {}.", state, broker, e);
            ctx.channel().close();
            return;
        }

        state = READY;
        requestResource(ctx);
    }

    private Map<String, String> loadStoredClientKeys() {
        final Map<String, String> clientKeys = new LinkedHashMap<>();
        for (final String clientId : clientIds) {
            final Path keyFile = clientKeyPath(clientId);
            if (!Files.exists(keyFile)) {
                return Map.of();
            }
            try {
                clientKeys.put(clientId, Files.readString(keyFile));
            }
            catch (final IOException e) {
                throw new IllegalStateException("Unable to read stored client key `" + keyFile + "`.", e);
            }
        }
        return clientKeys;
    }

    private void storeClientKeys(final Map<String, String> clientKeys) {
        try {
            Files.createDirectories(clientKeyDir);
            for (final Map.Entry<String, String> entry : clientKeys.entrySet()) {
                Files.writeString(clientKeyPath(entry.getKey()), entry.getValue());
            }
        }
        catch (final IOException e) {
            throw new IllegalStateException("Unable to store client keys in `" + clientKeyDir + "`.", e);
        }
    }

    private Path clientKeyPath(final String clientId) {
        return clientKeyDir.resolve(clientId + ".json");
    }

    private void requestResource(final ChannelHandlerContext ctx) {
        state = RESOURCE_REQUESTING;
        if (!waitingForResourceDetailsLogged) {
            LOG.info("[{}] Request resource at Broker {}.", state, broker);
        }
        this.taskRecord = new ConsumerLoggableRecord((DrasylAddress) ctx.channel().localAddress(), broker, source, input);
        final ResourceRequest request = new ResourceRequest(tags, priority);
        brokerChannel.writeAndFlush(request).addListener((ChannelFutureListener) future -> {
            if (future.isSuccess()) {
                state = RESOURCE_REQUESTED;
                if (!waitingForResourceDetailsLogged) {
                    LOG.info("[{}] Request {} at Broker {} arrived!", state, request, broker);
                }
                taskRecord.resourceRequested(priority);
            }
            else {
                state = CLOSED;
                LOG.info("[{}] Failed to sent request {} to Broker {}. Shutdown Consumer.", state, request, broker, future.cause());
                ctx.channel().close();
            }
        });

        if (timeoutGuard != null) {
            timeoutGuard.cancel(false);
            timeoutGuard = null;
        }
        timeoutGuard = ctx.executor().schedule(() -> {
            timeoutGuard = null;
            if (state == RESOURCE_REQUESTING) {
                state = CLOSED;
                LOG.info("[{}] Broker {} has not responded to our request {} within {}ms. Shutdown Consumer.", state, broker, request, RESOURCE_REQUEST_TIMEOUT);
                ctx.channel().close();
            }
        }, RESOURCE_REQUEST_TIMEOUT, MILLISECONDS);
    }

    private void gotResourceResponse(final ChannelHandlerContext ctx,
                                     final TaskletMessage msg,
                                     final DrasylAddress sender) {
        final ResourceResponse response = (ResourceResponse) msg;
        if (!waitingForResourceDetailsLogged || response.getPublicKey() != null) {
            LOG.info("[{}] Got resource response {} from Broker {}.", state, msg, sender);
        }
        if (timeoutGuard != null) {
            timeoutGuard.cancel(false);
            timeoutGuard = null;
        }
        token = response.getToken();
        provider = response.getPublicKey();
        taskRecord.resourceResponded(provider, token, tags);
        if (provider == null) {
            if (!waitingForResourceLogged) {
                LOG.info("[{}] Broker has not found any resource for us. Retry in {}ms. {} cycles remaining.", state, RETRY_INTERVAL, remainingCycles);
                out.println("No resources for offloading available. Retry in " + RETRY_INTERVAL + "ms. " + remainingCycles + " cycles remaining.");
                waitingForResourceLogged = true;
                waitingForResourceDetailsLogged = true;
            }
            logger.log(taskRecord);
            state = READY;
            ctx.executor().schedule(() -> requestResource(ctx), RETRY_INTERVAL, MILLISECONDS);

            return;
        }

        if (waitingForResourceLogged) {
            LOG.info("[{}] Broker found resource {} for us again.", state, provider);
            waitingForResourceLogged = false;
            waitingForResourceDetailsLogged = false;
        }
        createPendingQuery();
        state = PROVIDER_CONNECTION_ISSUED;
        LOG.info("[{}] Connect to Provider {}.", state, provider);
        providerChannel = new DrasylChannel((DrasylServerChannel) ctx.channel(), provider);
        ctx.pipeline().fireChannelRead(providerChannel);
    }

    private void createPendingQuery() {
        try {
            final JsonNode metadata = OBJECT_MAPPER.readTree(ciphertexts);
            query = new VNMIFEQuery(
                    session,
                    provider.toString(),
                    aggregator.toString(),
                    payload.getW(),
                    clientIds,
                    metadata.path("label").asText(),
                    metadata.path("counter").asLong());
            queryDigest = runtimeEnvironment.queryDigest(query);
            queryPending = true;
            analystResponse = null;
            aggregationResponse = null;
            LOG.info("[{}] Cached pending VN-MIFE query {} with digest {}.", state, query.getQid(), queryDigest);
        }
        catch (final JsonProcessingException e) {
            throw new IllegalStateException("Unable to read VN-MIFE ciphertext metadata for the query.", e);
        }
    }

    private void offloadTask(final ChannelHandlerContext ctx) {
        if (!aggregatorConnected) {
            LOG.info("[{}] Wait for connection to Aggregator {} before sending query {}.", state, aggregator, query.getQid());
            return;
        }
        final VNMIFEOffloadTask msg = new VNMIFEOffloadTask(token, source, query, ciphertexts);
        final CommitmentUpload upload = new CommitmentUpload(session, commitments);
        final AggregationRequest aggregationRequest = new AggregationRequest(query, session);
        final VNMIFEQuery pendingQuery = query;
        state = TASK_OFFLOADING;
        LOG.info("[{}] Send query {} to Analyst {} and Aggregator {}.", state, query.getQid(), provider, aggregator);
        aggregatorChannel.writeAndFlush(upload).addListener((ChannelFutureListener) future -> {
            if (!future.isSuccess()) {
                ctx.executor().execute(() -> aggregationSendFailed(ctx, pendingQuery, "commitment upload", future.cause()));
            }
        });
        aggregatorChannel.writeAndFlush(aggregationRequest).addListener((ChannelFutureListener) future -> {
            if (!future.isSuccess()) {
                ctx.executor().execute(() -> aggregationSendFailed(ctx, pendingQuery, "aggregation request", future.cause()));
            }
        });
        LOG.info("[{}] Offload payload summary: qid={}, clients={}, ciphertextSize={} chars, commitmentSize={} chars, weights={}x{}.", state, query.getQid(), clientIds.size(), ciphertexts.length(), commitments.length(), payload.getW().size(), payload.getW().isEmpty() ? 0 : payload.getW().get(0).size());
        taskRecord.offloadTask();
        final long offloadStartTime = System.nanoTime();
        cancelStatusGuard();
        statusGuard = ctx.executor().scheduleAtFixedRate(() -> {
            final long elapsed = (System.nanoTime() - offloadStartTime) / 1_000_000;
            LOG.info("[{}] Still sending task for session={} to Provider {} after {}ms: ciphertextSize={} chars, clients={}.", state, session, provider, elapsed, ciphertexts.length(), clientIds.size());
        }, STATUS_LOG_INTERVAL, STATUS_LOG_INTERVAL, MILLISECONDS);
        providerChannel.writeAndFlush(msg).addListener((ChannelFutureListener) future -> ctx.executor().execute(() -> {
            if (state != TASK_OFFLOADING || !queryPending) {
                return;
            }
            cancelStatusGuard();
            if (future.isSuccess()) {
                final TaskOffloaded taskOffloaded = new TaskOffloaded(token);
                state = TASK_OFFLOADED;
                LOG.info("[{}] Task arrived at Provider {}! Inform Broker {}.", state, provider, taskOffloaded);
                taskRecord.offloadedTask();

                brokerChannel.writeAndFlush(taskOffloaded).addListener(FIRE_EXCEPTION_ON_FAILURE);
                verifyIfComplete(ctx);
            }
            else {
                queryPending = false;
                final TaskFailed taskFailed = new TaskFailed(token);
                LOG.info("[{}] Failed to offload task {} to Provider {}. Inform Broker {}.", state, msg, provider, taskFailed, future.cause());

                provider = null;
                providerChannel = null;
                if (timeoutGuard != null) {
                    timeoutGuard.cancel(false);
                    timeoutGuard = null;
                }

                brokerChannel.writeAndFlush(taskFailed).addListener((ChannelFutureListener) future2 -> ctx.executor().execute(() -> {
                    LOG.info("[{}] Broker {} informed. Now retry.", state, broker, taskFailed);
                    state = READY;
                    requestResource(ctx);
                }));
            }
        }));

        if (timeoutGuard != null) {
            timeoutGuard.cancel(false);
            timeoutGuard = null;
        }
        final long waitStartTime = System.nanoTime();
        cancelStatusGuard();
        statusGuard = ctx.executor().scheduleAtFixedRate(() -> {
            final long elapsed = (System.nanoTime() - waitStartTime) / 1_000_000;
            LOG.info("[{}] Still waiting for result of session={} from Provider {} after {}ms.", state, session, provider, elapsed);
        }, STATUS_LOG_INTERVAL, STATUS_LOG_INTERVAL, MILLISECONDS);
        timeoutGuard = ctx.executor().schedule(() -> {
            timeoutGuard = null;
            cancelStatusGuard();
            queryPending = false;
            final TaskFailed taskFailed = new TaskFailed(token);
            LOG.info("[{}] Provider {} has not provided results for our task {} within {}ms. Inform Broker {}.", state, provider, msg, OFFLOAD_TASK_TIMEOUT, taskFailed);
            brokerChannel.writeAndFlush(taskFailed).addListener((ChannelFutureListener) future -> {
                state = CLOSED;
                LOG.info("[{}] Broker {} informed. Shutdown Consumer.", state, broker, taskFailed);
                ctx.channel().close();
            });
        }, OFFLOAD_TASK_TIMEOUT, MILLISECONDS);
    }

    private void aggregationSendFailed(final ChannelHandlerContext ctx,
                                       final VNMIFEQuery pendingQuery,
                                       final String message,
                                       final Throwable cause) {
        if (query != pendingQuery || !queryPending || state == CLOSED) {
            return;
        }

        queryPending = false;
        state = CLOSED;
        if (timeoutGuard != null) {
            timeoutGuard.cancel(false);
            timeoutGuard = null;
        }
        cancelStatusGuard();
        LOG.info("[{}] Failed to send {} for VN-MIFE query {} to Aggregator {}.", state, message, pendingQuery.getQid(), aggregator, cause);
        brokerChannel.writeAndFlush(new TaskFailed(token)).addListener(future -> ctx.channel().close());
    }

    private void verifyIfComplete(final ChannelHandlerContext ctx) {
        if (analystResponse == null || aggregationResponse == null) {
            return;
        }
        if (state != TASK_OFFLOADED) {
            return;
        }
        if (!queryPending) {
            LOG.info("Ignore additional VN-MIFE responses for terminal query {}.", query.getQid());
            return;
        }

        // Claim the locally cached query exactly once before invoking the stateless verifier.
        queryPending = false;
        if (timeoutGuard != null) {
            timeoutGuard.cancel(false);
            timeoutGuard = null;
        }
        cancelStatusGuard();

        final VNMIFEVerificationEnvelope envelope = new VNMIFEVerificationEnvelope(query, broker.toString(), analystResponse, aggregationResponse);
        final boolean valid;
        try {
            valid = runtimeEnvironment.verify(envelope, queryDigest);
        }
        catch (final RuntimeException e) {
            failVerification(ctx, e);
            return;
        }
        if (!valid) {
            failVerification(ctx, null);
            return;
        }

        state = RESULT_RECEIVED;
        final Object[] output = new Object[]{ analystResponse.getResult() };
        LOG.info("[{}] Accepted signed VN-MIFE result for query {} after digest {}, signature, and commitment verification.", state, query.getQid(), queryDigest);
        taskRecord.resultReturned(output, analystResponse.getExecutionTime());
        out.println("Output      : " + Arrays.toString(output));
        logger.log(taskRecord);

        final ChannelFuture informBrokerFuture = brokerChannel.writeAndFlush(new TaskResultReceived(token));
        out.println("Rem. Cycles : " + (remainingCycles - 1));
        if (--remainingCycles > 0) {
            final Runnable nextCycle = () -> {
                state = READY;
                provider = null;
                providerChannel = null;
                requestKey(ctx);
            };
            if (providerChannel != null) {
                providerChannel.close().addListener(future -> ctx.executor().execute(nextCycle));
            }
            else {
                nextCycle.run();
            }
        }
        else {
            state = CLOSED;
            informBrokerFuture.addListener(future -> ctx.channel().close());
        }
    }

    private void failVerification(final ChannelHandlerContext ctx,
                                  final RuntimeException cause) {
        state = CLOSED;
        if (cause == null) {
            LOG.info("[{}] Reject VN-MIFE result for query {} because verification failed.", state, query.getQid());
        }
        else {
            LOG.info("[{}] Reject VN-MIFE result for query {} because verification could not be completed.", state, query.getQid(), cause);
        }
        brokerChannel.writeAndFlush(new TaskFailed(token)).addListener(future -> ctx.channel().close());
    }

    private void cancelStatusGuard() {
        if (statusGuard != null) {
            statusGuard.cancel(false);
            statusGuard = null;
        }
    }

    enum State {
        STARTED,
        ONLINE,
        BROKER_CONNECTION_ISSUED,
        READY,
        RESOURCE_REQUESTING,
        RESOURCE_REQUESTED,
        KEY_REQUESTING,
        KEY_REQUESTED,
        PROVIDER_CONNECTION_ISSUED,
        PROVIDER_CONNECTION_ESTABLISHED,
        PROVIDER_CONNECTION_CLOSED,
        PROVIDER_CONNECTION_FAILED,
        TASK_OFFLOADING,
        TASK_OFFLOADED,
        RESULT_RECEIVED,
        CLOSED
    }
}
