package org.drasyl.jtasklet.vnmife;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

import static java.util.Objects.requireNonNull;

public class VNMIFEEncryptionArtifacts {
    private final String ciphertexts;
    private final String commitments;

    @JsonCreator
    public VNMIFEEncryptionArtifacts(@JsonProperty("ciphertexts") final String ciphertexts,
                                     @JsonProperty("commitments") final String commitments) {
        this.ciphertexts = requireNonNull(ciphertexts);
        this.commitments = requireNonNull(commitments);
    }

    public String getCiphertexts() {
        return ciphertexts;
    }

    public String getCommitments() {
        return commitments;
    }
}
