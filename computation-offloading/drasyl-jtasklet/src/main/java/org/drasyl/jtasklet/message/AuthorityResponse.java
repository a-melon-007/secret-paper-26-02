package org.drasyl.jtasklet.message;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

import static java.util.Objects.requireNonNull;

public class AuthorityResponse implements TaskletMessage {
    private final String queryDigest;
    private final String authorityMaterial;
    private final String signature;

    @JsonCreator
    public AuthorityResponse(@JsonProperty("queryDigest") final String queryDigest,
                             @JsonProperty("authorityMaterial") final String authorityMaterial,
                             @JsonProperty("signature") final String signature) {
        this.queryDigest = requireNonNull(queryDigest);
        this.authorityMaterial = requireNonNull(authorityMaterial);
        this.signature = requireNonNull(signature);
    }

    public String getQueryDigest() {
        return queryDigest;
    }

    public String getAuthorityMaterial() {
        return authorityMaterial;
    }

    public String getSignature() {
        return signature;
    }

    @Override
    public String toString() {
        return "AuthorityResponse{" +
                "queryDigest='" + queryDigest + '\'' +
                ", authorityMaterial=***, signature=***}";
    }
}
