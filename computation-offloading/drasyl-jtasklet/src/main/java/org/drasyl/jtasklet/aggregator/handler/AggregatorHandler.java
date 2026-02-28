package org.drasyl.jtasklet.aggregator.handler;

import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.util.concurrent.DefaultEventExecutorGroup;
import io.netty.util.concurrent.EventExecutorGroup;
import org.drasyl.channel.DrasylChannel;
import org.drasyl.handler.discovery.AddPathAndSuperPeerEvent;
import org.drasyl.handler.discovery.RemoveSuperPeerAndPathEvent;
import org.drasyl.identity.DrasylAddress;
import org.drasyl.identity.Identity;
import org.drasyl.jtasklet.event.ConnectionClosed;
import org.drasyl.jtasklet.event.MessageReceived;
import org.drasyl.jtasklet.message.AggregationRequest;
import org.drasyl.jtasklet.message.AggregationResponse;
import org.drasyl.jtasklet.message.CommitmentUpload;
import org.drasyl.jtasklet.message.TaskletMessage;
import org.drasyl.jtasklet.provider.runtime.VNMIFERuntimeEnvironment;
import org.drasyl.util.logging.Logger;
import org.drasyl.util.logging.LoggerFactory;

import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static java.util.Objects.requireNonNull;

public class AggregatorHandler extends ChannelInboundHandlerAdapter {
    private static final Logger LOG = LoggerFactory.getLogger(AggregatorHandler.class);
    private final Identity identity;
    private final VNMIFERuntimeEnvironment runtimeEnvironment;
    private final EventExecutorGroup vnmifeExecutor = new DefaultEventExecutorGroup(1);
    private final Set<DrasylAddress> superPeers = new HashSet<>();
    private final Map<String, String> commitments = new ConcurrentHashMap<>();

    public AggregatorHandler(final Identity identity,
                             final VNMIFERuntimeEnvironment runtimeEnvironment) {
        this.identity = requireNonNull(identity);
        this.runtimeEnvironment = requireNonNull(runtimeEnvironment);
    }

    @Override
    public void channelActive(final ChannelHandlerContext ctx) {
        ctx.fireChannelActive();
        LOG.info("Start VN-MIFE Aggregator {}.", ctx.channel().localAddress());
    }

    @Override
    public void channelInactive(final ChannelHandlerContext ctx) {
        vnmifeExecutor.shutdownGracefully();
        ctx.fireChannelInactive();
    }

    @Override
    public void userEventTriggered(final ChannelHandlerContext ctx,
                                   final Object evt) {
        if (evt instanceof AddPathAndSuperPeerEvent) {
            if (superPeers.add(((AddPathAndSuperPeerEvent) evt).getAddress()) && superPeers.size() == 1) {
                LOG.info("VN-MIFE Aggregator online.");
            }
        }
        else if (evt instanceof RemoveSuperPeerAndPathEvent) {
            if (superPeers.remove(((RemoveSuperPeerAndPathEvent) evt).getAddress()) && superPeers.isEmpty()) {
                LOG.info("VN-MIFE Aggregator offline.");
            }
        }
        else if (evt instanceof MessageReceived) {
            final MessageReceived<?> received = (MessageReceived<?>) evt;
            messageReceived(received.channel(), (TaskletMessage) received.msg());
        }
        else if (evt instanceof ConnectionClosed) {
            final String prefix = ((ConnectionClosed) evt).sender() + "/";
            commitments.keySet().removeIf(key -> key.startsWith(prefix));
        }

        ctx.fireUserEventTriggered(evt);
    }

    private void messageReceived(final DrasylChannel channel,
                                 final TaskletMessage msg) {
        final DrasylAddress sender = (DrasylAddress) channel.remoteAddress();

        if (msg instanceof CommitmentUpload) {
            final CommitmentUpload upload = (CommitmentUpload) msg;
            commitments.put(bundleKey(sender, upload.getBundleId()), upload.getCommitments());
            LOG.info("Stored VN-MIFE commitment bundle {} from Consumer {}.", upload.getBundleId(), sender);
        }
        else if (msg instanceof AggregationRequest) {
            aggregate(channel, sender, (AggregationRequest) msg);
        }
    }

    private void aggregate(final DrasylChannel channel,
                           final DrasylAddress sender,
                           final AggregationRequest request) {
        if (!identity.getIdentityPublicKey().toString().equals(request.getQuery().getAggregatorPublicKey())) {
            LOG.info("Reject VN-MIFE aggregation request from Consumer {}: query targets another Aggregator.", sender);
            return;
        }
        final String commitmentBundle = commitments.remove(bundleKey(sender, request.getBundleId()));
        if (commitmentBundle == null) {
            LOG.info("Reject VN-MIFE aggregation request from Consumer {}: commitment bundle {} is unknown or already consumed.", sender, request.getBundleId());
            return;
        }

        vnmifeExecutor.execute(() -> {
            try {
                final String queryDigest = runtimeEnvironment.queryDigest(request.getQuery());
                final String aggregatedCommitment = runtimeEnvironment.aggregate(commitmentBundle, request.getQuery());
                final String signature = runtimeEnvironment.signAggregator(queryDigest, aggregatedCommitment, identity.getIdentitySecretKey().toUnmaskedString());
                final AggregationResponse response = new AggregationResponse(queryDigest, aggregatedCommitment, signature);
                channel.writeAndFlush(response).addListener((ChannelFutureListener) future -> {
                    if (future.isSuccess()) {
                        LOG.info("Sent signed VN-MIFE aggregation response for query {} to Consumer {}.", request.getQuery().getQid(), sender);
                    }
                    else {
                        LOG.info("Failed to send VN-MIFE aggregation response for query {} to Consumer {}.", request.getQuery().getQid(), sender, future.cause());
                    }
                });
            }
            catch (final RuntimeException e) {
                LOG.info("Failed to aggregate commitments for VN-MIFE query {} from Consumer {}.", request.getQuery().getQid(), sender, e);
                channel.close();
            }
        });
    }

    private String bundleKey(final DrasylAddress sender,
                             final String bundleId) {
        return sender + "/" + bundleId;
    }
}
