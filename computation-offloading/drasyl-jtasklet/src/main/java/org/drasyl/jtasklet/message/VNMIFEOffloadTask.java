package org.drasyl.jtasklet.message;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.drasyl.jtasklet.vnmife.VNMIFEQuery;

import static java.util.Objects.requireNonNull;
import static org.drasyl.jtasklet.util.SourceUtil.minifySource;

/**
 * VN-MIFE-specific task request carrying the query that binds all protocol messages.
 */
public class VNMIFEOffloadTask implements TaskletMessage {
    private final String token;
    private final String source;
    private final VNMIFEQuery query;
    private final String ciphertexts;

    @JsonCreator
    public VNMIFEOffloadTask(@JsonProperty("token") final String token,
                             @JsonProperty("source") final String source,
                             @JsonProperty("query") final VNMIFEQuery query,
                             @JsonProperty("ciphertexts") final String ciphertexts) {
        this.token = requireNonNull(token);
        this.source = requireNonNull(source);
        this.query = requireNonNull(query);
        this.ciphertexts = requireNonNull(ciphertexts);
    }

    public String getToken() {
        return token;
    }

    public String getSource() {
        return source;
    }

    public VNMIFEQuery getQuery() {
        return query;
    }

    public String getCiphertexts() {
        return ciphertexts;
    }

    @Override
    public String toString() {
        return "VNMIFEOffloadTask{" +
                "token='" + token + '\'' +
                ", source='" + minifySource(source) + '\'' +
                ", query=" + query +
                ", ciphertexts=***}";
    }
}
