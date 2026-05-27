package burp;

/** Minimal stub for javac compilation only. Burp provides the real interface at runtime. */
public interface IBurpExtenderCallbacks {
    // This stub intentionally has no methods.
    // The real interface is provided by Burp's classloader at runtime.
    // Our Java BurpExtender only passes this object to Python via Py.java2py().
}
