package com.tryouraitools.slopsquat;

import com.intellij.ide.BrowserUtil;
import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.progress.ProgressManager;
import com.intellij.openapi.progress.Task;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import org.jetbrains.annotations.NotNull;

import java.nio.file.Path;

public final class LiveVerifyAction extends AnAction implements DumbAware {

    @Override
    public @NotNull ActionUpdateThread getActionUpdateThread() {
        return ActionUpdateThread.BGT;
    }

    @Override
    public void actionPerformed(@NotNull AnActionEvent e) {
        Project project = e.getProject();
        if (project == null || project.getBasePath() == null) return;
        Path root = Path.of(project.getBasePath());

        ProgressManager.getInstance().run(new Task.Backgroundable(project, "Verifying package names against live npm/PyPI & OSV.dev", false) {
            @Override
            public void run(@NotNull ProgressIndicator indicator) {
                try {
                    SlopSquatScanner.ScanResult local = SlopSquatScanner.scanWorkspace(root);
                    if (local.packages.isEmpty()) {
                        ApplicationManager.getApplication().invokeLater(() ->
                                SlopSquatToolWindowFactory.updateResults(project, "No npm or PyPI packages found in project.", "Add package.json, requirements.txt, or pyproject.toml first."));
                        return;
                    }
                    String apiKey = SlopSquatKeyStore.loadApiKey();
                    HostedMcpClient.LiveCheckResult live = HostedMcpClient.verifyPackagesLive(local.packages, apiKey);

                    ApplicationManager.getApplication().invokeLater(() -> {
                        if (live.quotaExceeded) {
                            SlopSquatToolWindowFactory.updateResults(
                                    project,
                                    "Free daily limit (5/day) reached. Unlock 1,000 checks for $9 (30d, no auto-renew).",
                                    live.rawBody
                            );
                            int choice = Messages.showDialog(
                                    project,
                                    "You reached the 5/day free live check quota.\nUnlock 1,000 live checks for 30 days with the $9 Starter Pass (no auto-renew, instant PDF/VAT receipt via Creem).",
                                    "AI SlopSquat Guard - Upgrade to $9 Starter Pass",
                                    new String[]{"Get $9 Starter Pass", "Annual Pro ($49/yr)", "Close"},
                                    0,
                                    Messages.getInformationIcon()
                            );
                            if (choice == 0) BrowserUtil.browse(SlopSquatScanner.STARTER_PASS_9_URL);
                            else if (choice == 1) BrowserUtil.browse(SlopSquatScanner.PRO_ANNUAL_49_URL);
                            return;
                        }
                        String remLabel = live.remainingHeader.isEmpty() ? "" : (" | Remaining: " + live.remainingHeader);
                        SlopSquatToolWindowFactory.updateResults(
                                project,
                                "Live npm/PyPI & OSV Check HTTP " + live.statusCode + remLabel,
                                live.rawBody
                        );
                    });
                } catch (Exception ex) {
                    ApplicationManager.getApplication().invokeLater(() ->
                            SlopSquatToolWindowFactory.updateResults(project, "Live verify error: " + ex.getMessage(), ex.toString()));
                }
            }
        });
    }
}
