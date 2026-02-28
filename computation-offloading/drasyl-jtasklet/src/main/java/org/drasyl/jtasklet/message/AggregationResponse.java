package org.drasyl.jtasklet.message;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

import static java.util.Objects.requireNonNull;

public class AggregationResponse implements TaskletMessage {
    private final String queryDigest;
    private final String aggregatedCommitment;
    private final String signature;

    @JsonCreator
    public AggregationResponse(@JsonProperty("queryDigest") final String queryDigest,
                               @JsonProperty("aggregatedCommitment") final String aggregatedCommitment,
                               @JsonProperty("signature") final String signature) {
        this.queryDigest = requireNonNull(queryDigest);
        this.aggregatedCommitment = requireNonNull(aggregatedCommitment);
        this.signature = requireNonNull(signature);
    }

    public String getQueryDigest() {
        return queryDigest;
    }

    public String getAggregatedCommitment() {
        return aggregatedCommitment;
    }

    public String getSignature() {
        return signature;
    }

    @Override
    public String toString() {
        return "AggregationResponse{" +
                "queryDigest='" + queryDigest + '\'' +
                ", aggregatedCommitment=***, signature=***}";
    }
}
