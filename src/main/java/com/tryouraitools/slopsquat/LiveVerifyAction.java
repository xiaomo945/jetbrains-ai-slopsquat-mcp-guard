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
                                    "Hosted call limit reached (free tier shares 2 calls/day per IP). Local scans remain free.",
                                    live.rawBody
                            );
                            int choice = Messages.showDialog(
                                    project,
                                    "Free calls unavailable for this IP (2 free calls/day per IP), or your paid key quota is limited.\nUnlock 1,000 live calls for 30 days ($9 one-time Solo Pass) or 15,000 calls for 90 days ($49 one-time Team Pass, zero auto-renew, instant PDF/VAT receipt via Creem).",
                                    "AI SlopSquat Guard - Hosted Call Limit",
                                    new String[]{"Get $9 Solo Pass (30d)", "Get $49 Team Pass (90d)", "Close"},
                                    0,
                                    Messages.getInformationIcon()
                            );
                            if (choice == 0) BrowserUtil.browse(SlopSquatScanner.STARTER_PASS_9_URL);
                            else if (choice == 1) BrowserUtil.browse(SlopSquatScanner.TEAM_PASS_49_URL);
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
