package org.drasyl.jtasklet.message;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

import static java.util.Objects.requireNonNull;

public class CommitmentUpload implements TaskletMessage {
    private final String bundleId;
    private final String commitments;

    @JsonCreator
    public CommitmentUpload(@JsonProperty("bundleId") final String bundleId,
                            @JsonProperty("commitments") final String commitments) {
        this.bundleId = requireNonNull(bundleId);
        this.commitments = requireNonNull(commitments);
    }

    public String getBundleId() {
        return bundleId;
    }

    public String getCommitments() {
        return commitments;
    }

    @Override
    public String toString() {
        return "CommitmentUpload{" +
                "bundleId='" + bundleId + '\'' +
                ", commitments=***}";
    }
}
