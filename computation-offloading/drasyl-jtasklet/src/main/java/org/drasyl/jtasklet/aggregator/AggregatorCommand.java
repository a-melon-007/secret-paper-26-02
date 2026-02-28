package org.drasyl.jtasklet.aggregator;

import io.netty.channel.ChannelHandler;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import org.drasyl.cli.ChannelOptions;
import org.drasyl.identity.Identity;
import org.drasyl.jtasklet.aggregator.channel.AggregatorChannelInitializer;
import org.drasyl.jtasklet.channel.ChildChannelInitializer;
import org.drasyl.jtasklet.provider.runtime.VNMIFERuntimeEnvironment;
import org.drasyl.util.EventLoopGroupUtil;
import org.drasyl.util.Worm;
import org.drasyl.util.logging.Logger;
import org.drasyl.util.logging.LoggerFactory;
import picocli.CommandLine.Command;

@Command(
        name = "aggregator",
        description = "Starts a VN-MIFE commitment aggregator.",
        showDefaultValues = true
)
public class AggregatorCommand extends ChannelOptions {
    private static final Logger LOG = LoggerFactory.getLogger(AggregatorCommand.class);
    private static final EventLoopGroup group = EventLoopGroupUtil.getBestEventLoopGroup(1);

    public AggregatorCommand() {
        super(new NioEventLoopGroup(1), new NioEventLoopGroup(1));
    }

    @Override
    protected ChannelHandler getHandler(final Worm<Integer> exitCode,
                                        final Identity identity) {
        return new AggregatorChannelInitializer(identity, group, bindAddress, networkId, onlineTimeoutMillis, superPeers, !protocolArmDisabled, new VNMIFERuntimeEnvironment());
    }

    @Override
    protected ChannelHandler getChildHandler(final Worm<Integer> exitCode,
                                             final Identity identity) {
        return new ChildChannelInitializer(out, false);
    }

    @Override
    protected Logger log() {
        return LOG;
    }
}
