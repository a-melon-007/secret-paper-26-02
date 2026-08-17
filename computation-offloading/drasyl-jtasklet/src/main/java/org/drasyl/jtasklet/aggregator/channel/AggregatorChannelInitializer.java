package org.drasyl.jtasklet.aggregator.channel;

import io.netty.channel.EventLoopGroup;
import org.drasyl.channel.DrasylServerChannel;
import org.drasyl.cli.channel.AbstractChannelInitializer;
import org.drasyl.identity.Identity;
import org.drasyl.identity.IdentityPublicKey;
import org.drasyl.jtasklet.aggregator.handler.AggregatorHandler;
import org.drasyl.jtasklet.provider.runtime.VNMIFERuntimeEnvironment;

import java.net.InetSocketAddress;
import java.util.Map;

import static java.util.Objects.requireNonNull;

public class AggregatorChannelInitializer extends AbstractChannelInitializer {
    private final VNMIFERuntimeEnvironment runtimeEnvironment;

    @SuppressWarnings("java:S107")
    public AggregatorChannelInitializer(final Identity identity,
                                        final EventLoopGroup udpServerGroup,
                                        final InetSocketAddress bindAddress,
                                        final int networkId,
                                        final long onlineTimeoutMillis,
                                        final Map<IdentityPublicKey, InetSocketAddress> superPeers,
                                        final boolean protocolArmEnabled,
                                        final VNMIFERuntimeEnvironment runtimeEnvironment) {
        super(identity, udpServerGroup, bindAddress, networkId, onlineTimeoutMillis, superPeers, protocolArmEnabled);
        this.runtimeEnvironment = requireNonNull(runtimeEnvironment);
    }

    @Override
    protected void initChannel(final DrasylServerChannel ch) {
        super.initChannel(ch);
        ch.pipeline().addLast(new AggregatorHandler(identity, runtimeEnvironment));
    }
}
