package burp;

import org.python.core.Py;
import org.python.core.PyObject;
import org.python.core.PyString;
import org.python.core.PySystemState;
import org.python.util.PythonInterpreter;

import java.io.*;
import java.nio.file.Files;
import java.util.Properties;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Autorize – Burp Suite Extension (JAR distribution)
 *
 * This Java class is the Burp-facing entry point.  It:
 *   1. Extracts the embedded Python packages ZIP and Autorize.py into a
 *      temporary directory.
 *   2. Initialises a Jython PythonInterpreter with that directory on sys.path.
 *   3. Executes Autorize.py, retrieves the Python BurpExtender class, and
 *      delegates registerExtenderCallbacks() to it.
 *
 * The embedded resources are placed into the JAR root by build_jar.py:
 *   /Autorize.py            – main extension entry point
 *   /autorize_packages.zip  – gui/, authorization/, helpers/ packages
 */
public class BurpExtender implements IBurpExtender {

    /** Shared temp dir reused across multiple instantiations (Burp may reload). */
    private static volatile File sTmpDir = null;

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        try {
            File tmpDir = getOrCreateTmpDir();

            // ----------------------------------------------------------------
            // Initialise Jython
            // ----------------------------------------------------------------
            Properties pre = new Properties();
            pre.setProperty("python.import.site",    "false");
            pre.setProperty("python.cachedir.skip",  "true");
            pre.setProperty("python.verbose",        "warning");
            PythonInterpreter.initialize(System.getProperties(), pre, new String[0]);

            PySystemState pss = new PySystemState();
            pss.path.insert(0, new PyString(tmpDir.getAbsolutePath()));

            PythonInterpreter interp = new PythonInterpreter(null, pss);

            // ----------------------------------------------------------------
            // Execute Autorize.py and delegate to its BurpExtender class
            // ----------------------------------------------------------------
            File mainPy = new File(tmpDir, "Autorize.py");
            interp.execfile(mainPy.getAbsolutePath());

            PyObject pyClass    = interp.get("BurpExtender");
            PyObject pyInstance = pyClass.__call__();
            pyInstance.invoke("registerExtenderCallbacks", Py.java2py(callbacks));

        } catch (Exception e) {
            System.err.println("[Autorize-JAR] Failed to initialise extension: " + e.getMessage());
            e.printStackTrace();
        }
    }

    // -----------------------------------------------------------------------
    // Resource extraction helpers
    // -----------------------------------------------------------------------

    private static synchronized File getOrCreateTmpDir() throws IOException {
        if (sTmpDir != null && sTmpDir.exists()) return sTmpDir;

        File tmpDir = Files.createTempDirectory("autorize_jar_").toFile();
        tmpDir.deleteOnExit();

        // 1. Extract Autorize.py
        extractResource("/Autorize.py", new File(tmpDir, "Autorize.py"));

        // 2. Unzip embedded packages into tmpDir
        InputStream pkgStream = BurpExtender.class.getResourceAsStream("/autorize_packages.zip");
        if (pkgStream == null) {
            throw new IOException("[Autorize-JAR] /autorize_packages.zip not found in JAR");
        }
        try (ZipInputStream zis = new ZipInputStream(pkgStream)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().replace('/', File.separatorChar);
                File out = new File(tmpDir, name);
                if (entry.isDirectory()) {
                    out.mkdirs();
                } else {
                    out.getParentFile().mkdirs();
                    try (FileOutputStream fos = new FileOutputStream(out)) {
                        pipe(zis, fos);
                    }
                }
                zis.closeEntry();
            }
        }

        sTmpDir = tmpDir;
        return tmpDir;
    }

    private static void extractResource(String resource, File dest) throws IOException {
        InputStream is = BurpExtender.class.getResourceAsStream(resource);
        if (is == null) throw new IOException("Resource not found: " + resource);
        try (FileOutputStream fos = new FileOutputStream(dest)) {
            pipe(is, fos);
        } finally {
            is.close();
        }
    }

    private static void pipe(InputStream in, OutputStream out) throws IOException {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
    }
}
