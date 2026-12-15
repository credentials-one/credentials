package io.jenkins.plugins.credentialsvault;

import hudson.Extension;
import hudson.util.Secret;
import one.credentials.sdk.CredentialsClient;
import jenkins.model.GlobalConfiguration;
import net.sf.json.JSONObject;
import org.jenkinsci.Symbol;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.StaplerRequest;

@Extension
@Symbol("credentialsOneConfig")
public class CredentialsVaultGlobalConfig extends GlobalConfiguration {
    private String baseUrl;
    private Secret token;
    private Secret decryptionKey;

    public CredentialsVaultGlobalConfig() {
        load();
    }

    public static CredentialsVaultGlobalConfig get() {
        return GlobalConfiguration.all().get(CredentialsVaultGlobalConfig.class);
    }

    public String getBaseUrl() {
        return baseUrl;
    }

    @DataBoundSetter
    public void setBaseUrl(String baseUrl) {
        this.baseUrl = baseUrl;
        save();
    }

    public Secret getToken() {
        return token;
    }

    @DataBoundSetter
    public void setToken(Secret token) {
        this.token = token;
        save();
    }

    public Secret getDecryptionKey() {
        return decryptionKey;
    }

    @DataBoundSetter
    public void setDecryptionKey(Secret decryptionKey) {
        this.decryptionKey = decryptionKey;
        save();
    }

    public CredentialsClient newClient() {
        String url = (baseUrl != null && !baseUrl.isBlank()) ? baseUrl : System.getenv("CREDENTIALS_URL");
        if (url == null || url.isBlank()) url = System.getenv("CREDENTIALS_BASE_URL");
        if (url == null || url.isBlank()) url = "https://credentials.one";
        String tok = (token != null) ? token.getPlainText() : System.getenv("CREDENTIALS_TOKEN");
        String key = (decryptionKey != null) ? decryptionKey.getPlainText() : System.getenv("CREDENTIALS_KEY");
        return new CredentialsClient(
                url,
                tok,
                key,
                java.time.Duration.ofSeconds(30),
                "jenkins",
                System.getenv("CREDENTIALS_REQUEST_SECRET"),
                System.getenv("CREDENTIALS_CLIENT_ID"),
                System.getenv("CREDENTIALS_CLIENT_SECRET")
        );
    }

    @Override
    public boolean configure(StaplerRequest req, JSONObject json) throws FormException {
        req.bindJSON(this, json);
        save();
        return true;
    }
}
