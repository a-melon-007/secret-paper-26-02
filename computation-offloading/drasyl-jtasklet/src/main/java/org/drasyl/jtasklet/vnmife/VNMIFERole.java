package org.drasyl.jtasklet.vnmife;

public enum VNMIFERole {
    AUTHORITY("authority"),
    ANALYST("analyst"),
    AGGREGATOR("aggregator");

    private final String cliName;

    VNMIFERole(final String cliName) {
        this.cliName = cliName;
    }

    public String getCliName() {
        return cliName;
    }
}
