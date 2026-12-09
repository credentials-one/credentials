package io.jenkins.plugins.credentialsvault;

import com.cloudbees.plugins.credentials.common.StandardCredentials;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.FilePath;
import hudson.Launcher;
import hudson.model.Run;
import hudson.model.TaskListener;
import one.credentials.sdk.CredentialsClient;
import org.jenkinsci.Symbol;
import org.jenkinsci.plugins.credentialsbinding.BindingDescriptor;
import org.jenkinsci.plugins.credentialsbinding.MultiBinding;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;

import java.io.IOException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Jenkins Credentials Binding supporting zero-knowledge secret injection with automatic log masking:
 *
 * withCredentials([credentialsVault(item: 'Production DB', usernameVariable: 'DB_USER', passwordVariable: 'DB_PASS')]) {
 *     sh 'psql -U "$DB_USER" ...'
 * }
 */
public class CredentialsVaultBinding extends MultiBinding<StandardCredentials> {
    private final String item;
    private String usernameVariable;
    private String passwordVariable;
    private String totpVariable;

    @DataBoundConstructor
    public CredentialsVaultBinding(String item) {
        super("unused");
        this.item = item;
    }

    public String getItem() {
        return item;
    }

    public String getUsernameVariable() {
        return usernameVariable;
    }

    @DataBoundSetter
    public void setUsernameVariable(String usernameVariable) {
        this.usernameVariable = usernameVariable;
    }

    public String getPasswordVariable() {
        return passwordVariable;
    }

    @DataBoundSetter
    public void setPasswordVariable(String passwordVariable) {
        this.passwordVariable = passwordVariable;
    }

    public String getTotpVariable() {
        return totpVariable;
    }

    @DataBoundSetter
    public void setTotpVariable(String totpVariable) {
        this.totpVariable = totpVariable;
    }

    @Override
    protected Class<StandardCredentials> type() {
        return StandardCredentials.class;
    }

    @Override
    @SuppressWarnings("unchecked")
    public MultiEnvironment bind(@NonNull Run<?, ?> build, FilePath workspace, Launcher launcher, @NonNull TaskListener listener)
            throws IOException, InterruptedException {
        CredentialsVaultGlobalConfig cfg = CredentialsVaultGlobalConfig.get();
        if (cfg == null) {
            throw new IOException("CredentialsVaultGlobalConfig is unavailable");
        }
        CredentialsClient client = cfg.newClient();
        Map<String, Object> resolved = client.resolveItem(item);
        String id = String.valueOf(resolved.get("id"));
        Map<String, Object> data = (Map<String, Object>) resolved.get("data");
        String password = client.getItemPassword(id);

        Map<String, String> envMap = new HashMap<>();
        if (usernameVariable != null && !usernameVariable.isBlank() && data != null && data.get("username") != null) {
            envMap.put(usernameVariable, String.valueOf(data.get("username")));
        }
        if (passwordVariable != null && !passwordVariable.isBlank() && password != null) {
            envMap.put(passwordVariable, password);
        }
        if (totpVariable != null && !totpVariable.isBlank() && data != null && data.get("totp") != null) {
            envMap.put(totpVariable, String.valueOf(data.get("totp")));
        }
        return new MultiEnvironment(envMap);
    }

    @Override
    public Set<String> variables(Run<?, ?> build) {
        Set<String> vars = new HashSet<>();
        if (usernameVariable != null && !usernameVariable.isBlank()) vars.add(usernameVariable);
        if (passwordVariable != null && !passwordVariable.isBlank()) vars.add(passwordVariable);
        if (totpVariable != null && !totpVariable.isBlank()) vars.add(totpVariable);
        return vars;
    }

    @Extension
    @Symbol("credentialsOne")
    public static class DescriptorImpl extends BindingDescriptor<StandardCredentials> {
        @Override
        protected Class<StandardCredentials> type() {
            return StandardCredentials.class;
        }

        @NonNull
        @Override
        public String getDisplayName() {
            return "Credentials.one Zero-Knowledge Vault Item";
        }

        @Override
        public boolean requiresWorkspace() {
            return false;
        }
    }
}
