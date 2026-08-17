package org.drasyl.jtasklet.vnmife;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.drasyl.jtasklet.message.AggregationResponse;
import org.drasyl.jtasklet.message.AnalystResponse;

import static java.util.Objects.requireNonNull;

public class VNMIFEVerificationEnvelope {
    private final VNMIFEQuery query;
    private final String authorityPublicKey;
    private final AnalystResponse analystResponse;
    private final AggregationResponse aggregationResponse;

    @JsonCreator
    public VNMIFEVerificationEnvelope(@JsonProperty("query") final VNMIFEQuery query,
                                      @JsonProperty("authorityPublicKey") final String authorityPublicKey,
                                      @JsonProperty("analystResponse") final AnalystResponse analystResponse,
                                      @JsonProperty("aggregationResponse") final AggregationResponse aggregationResponse) {
        this.query = requireNonNull(query);
        this.authorityPublicKey = requireNonNull(authorityPublicKey);
        this.analystResponse = requireNonNull(analystResponse);
        this.aggregationResponse = requireNonNull(aggregationResponse);
    }

    public VNMIFEQuery getQuery() {
        return query;
    }

    public String getAuthorityPublicKey() {
        return authorityPublicKey;
    }

    public AnalystResponse getAnalystResponse() {
        return analystResponse;
    }

    public AggregationResponse getAggregationResponse() {
        return aggregationResponse;
    }
}
