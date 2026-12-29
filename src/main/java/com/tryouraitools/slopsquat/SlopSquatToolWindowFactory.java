package com.tryouraitools.slopsquat;

import com.intellij.ide.BrowserUtil;
import com.intellij.openapi.actionSystem.ActionManager;
import com.intellij.openapi.actionSystem.ActionPlaces;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.CommonDataKeys;
import com.intellij.openapi.actionSystem.DataContext;
import com.intellij.openapi.actionSystem.ex.ActionUtil;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.wm.ToolWindow;
import com.intellij.openapi.wm.ToolWindowFactory;
import com.intellij.ui.components.JBLabel;
import com.intellij.ui.components.JBPanel;
import com.intellij.ui.components.JBScrollPane;
import com.intellij.ui.content.Content;
import com.intellij.ui.content.ContentFactory;
import com.intellij.util.ui.JBUI;
import org.jetbrains.annotations.NotNull;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class SlopSquatToolWindowFactory implements ToolWindowFactory, DumbAware {

    private static final Map<Project, JTextArea> OUTPUT_BY_PROJECT = new ConcurrentHashMap<>();
    private static final Map<Project, JBLabel> STATUS_BY_PROJECT = new ConcurrentHashMap<>();

    public static void updateResults(Project project, String statusLine, String reportBody) {
        if (project == null) return;
        JBLabel lbl = STATUS_BY_PROJECT.get(project);
        if (lbl != null) lbl.setText(statusLine);
        JTextArea area = OUTPUT_BY_PROJECT.get(project);
        if (area != null) {
            area.setText(reportBody);
            area.setCaretPosition(0);
        }
    }

    @Override
    public void createToolWindowContent(@NotNull Project project, @NotNull ToolWindow toolWindow) {
        JBPanel<?> root = new JBPanel<>(new BorderLayout(0, 8));
        root.setBorder(JBUI.Borders.empty(10));

        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));

        JBLabel title = new JBLabel("AI SlopSquat & MCP Config Guard (100% Local Zero-Upload)");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 13f));
        top.add(title);
        top.add(Box.createVerticalStrut(4));

        JBLabel status = new JBLabel("Ready. Click 'Scan Project' to audit package.json, requirements.txt, pyproject.toml & MCP configs.");
        STATUS_BY_PROJECT.put(project, status);
        top.add(status);
        top.add(Box.createVerticalStrut(8));

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        buttons.add(makeActionButton(project, "Scan Project (Free)", "com.tryouraitools.slopsquat.ScanWorkspace"));
        buttons.add(makeActionButton(project, "Verify Live (2/day IP)", "com.tryouraitools.slopsquat.LiveVerify"));
        buttons.add(makeActionButton(project, "Export SARIF", "com.tryouraitools.slopsquat.ExportSarif"));
        buttons.add(makeActionButton(project, "Activate $9 Pass", "com.tryouraitools.slopsquat.ActivateKey"));
        buttons.add(makeActionButton(project, "Copy Expense Note", "com.tryouraitools.slopsquat.CopyExpenseNote"));

        JButton getPassBtn = new JButton("Get $9 Starter Pass (30d)");
        getPassBtn.addActionListener(e -> BrowserUtil.browse(SlopSquatScanner.STARTER_PASS_9_URL));
        buttons.add(getPassBtn);

        top.add(buttons);
        root.add(top, BorderLayout.NORTH);

        JTextArea output = new JTextArea();
        output.setEditable(false);
        output.setLineWrap(true);
        output.setWrapStyleWord(true);
        output.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        output.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        output.setText(
                "Zero-upload local scanner ready.\n\n" +
                "Supported files:\n" +
                "  - package.json, requirements.txt, pyproject.toml\n" +
                "  - .junie/mcp.json, .cursor/mcp.json, .vscode/mcp.json, mcp.json, claude_desktop_config.json\n\n" +
                "Optional live cloud check (2 free calls/day per IP, package names and versions only):\n" +
                "  - Verifies npm/PyPI 404 hallucinated packages, <30d slopsquatting age, and OSV.dev CVEs.\n" +
                "  - Need more? $9 one-time 30d Solo Pass (1,000 calls) or $49 one-time 90d Team Pass (15,000 calls, zero auto-renew, Creem PDF/VAT receipt)."
        );
        OUTPUT_BY_PROJECT.put(project, output);

        root.add(new JBScrollPane(output), BorderLayout.CENTER);

        Content content = ContentFactory.getInstance().createContent(root, "", false);
        toolWindow.getContentManager().addContent(content);
    }

    private static JButton makeActionButton(Project project, String label, String actionId) {
        JButton btn = new JButton(label);
        btn.addActionListener(e -> {
            AnAction action = ActionManager.getInstance().getAction(actionId);
            if (action != null) {
                DataContext ctx = dataId -> CommonDataKeys.PROJECT.is(dataId) ? project : null;
                ActionUtil.invokeAction(action, ctx, ActionPlaces.TOOLWINDOW_CONTENT, null, null);
            }
        });
        return btn;
    }
}
