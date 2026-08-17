package org.drasyl.jtasklet.message;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.drasyl.jtasklet.vnmife.VNMIFEQuery;

import static java.util.Objects.requireNonNull;

public class AggregationRequest implements TaskletMessage {
    private final VNMIFEQuery query;
    private final String bundleId;

    @JsonCreator
    public AggregationRequest(@JsonProperty("query") final VNMIFEQuery query,
                              @JsonProperty("bundleId") final String bundleId) {
        this.query = requireNonNull(query);
        this.bundleId = requireNonNull(bundleId);
    }

    public VNMIFEQuery getQuery() {
        return query;
    }

    public String getBundleId() {
        return bundleId;
    }

    @Override
    public String toString() {
        return "AggregationRequest{" +
                "query=" + query +
                ", bundleId='" + bundleId + "'}";
    }
}
