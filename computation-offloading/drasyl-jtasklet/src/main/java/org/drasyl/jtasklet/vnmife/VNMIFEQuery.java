package org.drasyl.jtasklet.vnmife;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

import static java.util.Objects.requireNonNull;

/**
 * Complete query description shared by consumer, analyst, aggregator, and authority.
 * Canonical encoding and hashing are deliberately delegated to the VNMIFE CLI.
 */
public class VNMIFEQuery {
    private final String qid;
    private final String analystPublicKey;
    private final String aggregatorPublicKey;
    private final List<List<Integer>> weights;
    private final List<String> clientIds;
    private final String label;
    private final long counter;

    @JsonCreator
    public VNMIFEQuery(@JsonProperty("qid") final String qid,
                       @JsonProperty("analystPublicKey") final String analystPublicKey,
                       @JsonProperty("aggregatorPublicKey") final String aggregatorPublicKey,
                       @JsonProperty("weights") final List<List<Integer>> weights,
                       @JsonProperty("clientIds") final List<String> clientIds,
                       @JsonProperty("label") final String label,
                       @JsonProperty("counter") final long counter) {
        this.qid = requireNonNull(qid);
        this.analystPublicKey = requireNonNull(analystPublicKey);
        this.aggregatorPublicKey = requireNonNull(aggregatorPublicKey);
        this.weights = requireNonNull(weights);
        this.clientIds = requireNonNull(clientIds);
        this.label = requireNonNull(label);
        this.counter = counter;
    }

    public String getQid() {
        return qid;
    }

    public String getAnalystPublicKey() {
        return analystPublicKey;
    }

    public String getAggregatorPublicKey() {
        return aggregatorPublicKey;
    }

    public List<List<Integer>> getWeights() {
        return weights;
    }

    public List<String> getClientIds() {
        return clientIds;
    }

    public String getLabel() {
        return label;
    }

    public long getCounter() {
        return counter;
    }

    @Override
    public String toString() {
        return "VNMIFEQuery{" +
                "qid='" + qid + '\'' +
                ", analystPublicKey='" + analystPublicKey + '\'' +
                ", aggregatorPublicKey='" + aggregatorPublicKey + '\'' +
                ", weights=List[" + weights.size() + "]" +
                ", clientIds=List[" + clientIds.size() + "]" +
                ", label='" + label + '\'' +
                ", counter=" + counter +
                '}';
    }
}
