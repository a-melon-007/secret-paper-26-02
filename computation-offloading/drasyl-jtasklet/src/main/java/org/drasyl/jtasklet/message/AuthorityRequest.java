package org.drasyl.jtasklet.message;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.drasyl.jtasklet.vnmife.VNMIFEQuery;

import static java.util.Objects.requireNonNull;

public class AuthorityRequest implements TaskletMessage {
    private final String token;
    private final VNMIFEQuery query;

    @JsonCreator
    public AuthorityRequest(@JsonProperty("token") final String token,
                            @JsonProperty("query") final VNMIFEQuery query) {
        this.token = requireNonNull(token);
        this.query = requireNonNull(query);
    }

    public String getToken() {
        return token;
    }

    public VNMIFEQuery getQuery() {
        return query;
    }

    @Override
    public String toString() {
        return "AuthorityRequest{" +
                "token='" + token + '\'' +
                ", query=" + query +
                '}';
    }
}
