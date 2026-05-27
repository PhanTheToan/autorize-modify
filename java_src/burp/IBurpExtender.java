package burp;

/** Minimal stub for javac compilation only. Burp provides the real interface at runtime. */
public interface IBurpExtender {
    void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks);
}
