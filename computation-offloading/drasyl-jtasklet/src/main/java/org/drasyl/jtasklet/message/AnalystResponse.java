package org.drasyl.jtasklet.message;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

import static java.util.Objects.requireNonNull;
import static org.drasyl.util.Preconditions.requireNonNegative;

public class AnalystResponse implements TaskletMessage {
    private final String queryDigest;
    private final String result;
    private final long executionTime;
    private final String signature;
    private final AuthorityResponse authorityResponse;

    @JsonCreator
    public AnalystResponse(@JsonProperty("queryDigest") final String queryDigest,
                           @JsonProperty("result") final String result,
                           @JsonProperty("executionTime") final long executionTime,
                           @JsonProperty("signature") final String signature,
                           @JsonProperty("authorityResponse") final AuthorityResponse authorityResponse) {
        this.queryDigest = requireNonNull(queryDigest);
        this.result = requireNonNull(result);
        this.executionTime = requireNonNegative(executionTime);
        this.signature = requireNonNull(signature);
        this.authorityResponse = requireNonNull(authorityResponse);
    }

    public String getQueryDigest() {
        return queryDigest;
    }

    public String getResult() {
        return result;
    }

    public long getExecutionTime() {
        return executionTime;
    }

    public String getSignature() {
        return signature;
    }

    public AuthorityResponse getAuthorityResponse() {
        return authorityResponse;
    }

    @Override
    public String toString() {
        return "AnalystResponse{" +
                "queryDigest='" + queryDigest + '\'' +
                ", result='" + result + '\'' +
                ", executionTime=" + executionTime +
                ", signature=***, authorityResponse=" + authorityResponse +
                '}';
    }
}
