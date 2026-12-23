---
title: Manual findings and notes
type: how-to
audience: [developer, maintainer, owner, admin, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - projects.new_finding
  - projects.edit_finding
  - notes.add_finding_note_route
  - notes.edit_finding_note_route
  - notes.delete_finding_note_route
  - config.config_findings
  - projects.delete_manual_finding
settings: []
enabled_by:
---

# Manual findings and notes

Record findings from pentests and code reviews by hand, correct a finding's details, write notes on findings, and keep manual assessments for an Environment.

## Before you start {#before-you-start}

- To create or edit a finding, you need developer access or higher on the Project, or the `admin` or `sec_admin` role.
- To delete a finding, you need maintainer access or higher on the Project, or the `admin` or `sec_admin` role. Only findings created by hand can be deleted.
- To see the notes on a finding and add one, you need viewer access or higher on the Project. An `admin` or `sec_admin` can always add notes.
- To edit or delete a note, you must be its author, or you must have the `admin` role.
- To manage an Environment's manual assessment findings, you need maintainer or owner access on the Project, or the `admin` or `sec_admin` role.

## Create a manual finding {#creating-a-manual-finding}

Use a manual finding for a problem found in a penetration test, a threat model or a manual code review.

![The form for a new manual finding](../img/findings/new-finding-form.png#only-light)
![The form for a new manual finding](../img/findings/new-finding-form-dark.png#only-dark)

1. Open the Project page and select **New finding**. A Project that is excluded by policy cannot take findings, and the page says so.
2. Under **Core Information**, fill in the required fields:
   - **Finding Title**.
   - **Severity**: **Critical**, **High**, **Medium**, **Low** or **Info**.
   - **Environment**: one of the Project's Environments.
   - **Description** (Markdown is supported).
   - Optionally **Mitigation** and **Steps to Reproduce** (Markdown is supported).
3. Under **Technical Context**, optionally enter **Component Name**, **Component Version**, **File Path** and **Line Number**.
4. Under **Vulnerability Metrics**, optionally enter **CVE**, **CWE (Number only)**, **CVSSv3 Score** (0 to 10) and **References**. Turn on **Mark as Verified** if you have validated the finding.
5. Select **Create Finding**.

The dashboard sets the SLA due date from the severity where an SLA policy applies, computes the priority, writes an audit log entry and returns you to the Project page.

## Edit a finding {#editing-a-finding}

You can edit manual findings and findings imported from a scanner.

1. Open the finding and select **Edit**.
2. Change the fields. **Finding Title**, **Severity** and **Description** are required. If the scanner guessed wrong, you can also change **Source Classification** (**OS**, **Package**, **Code**, DAST, **Secret** or **License**).
3. Select **Save Changes**, or **Cancel** to leave without saving.

On an imported finding the page warns that importing the scan again may overwrite your changes or resolve the finding.

A save writes an audit log entry and adds a note to the finding that lists the fields you changed. A new severity recalculates the SLA due date. If you change the file path, line, component, CVE or CWE of a verified finding, the verification is cleared and a case is opened in the [Review queue](review-queue.md).

## Delete a manual finding {#deleting-a-manual-finding}

1. Open the manual finding and select **Edit**.
2. Select **Delete** and confirm.

Only a finding created by hand can be deleted. The deletion is written to the audit log.

## Notes on findings {#managing-finding-notes}

Notes are in **Notes & Activity** on the finding page. The same list holds the notes the dashboard writes itself, for example the note that records a manual edit, and the AI Review Bot's notes.

![The Notes and Activity card of a finding, where the note field is](../img/findings/timeline.png#only-light)
![The Notes and Activity card of a finding, where the note field is](../img/findings/timeline-dark.png#only-dark)

- To add a note, write it in the field and select **Add Note**. An empty note is ignored. Notes are shown as Markdown.
- To edit a note, open its menu, select **Edit**, change the text in the **Edit Note** window and select **Save Changes**.
- To delete a note, open its menu, select **Delete** and confirm.

The menu appears only on notes you may change. The AI Review Bot's notes have none.

## Manual findings of an Environment {#managing-environment-manual-findings}

An Environment has its own list of manual findings, kept in a test called Manual Assessment that the dashboard creates the first time you open the list.

1. Select **Inventory › Project management** and open the Environments of the Project.
2. On the Environment's row, select the button titled **Findings**.
3. Select **Add Finding**. In the **Add Manual Finding** window enter the **Title** (required), the **Severity** (**Medium** by default) and the **Status** (**Active** or **Inactive**), and optionally **Component Name**, **Component Version**, **Description** and **Mitigation**. Select **Add Finding**.
4. To change an entry, use the edit button on its row, change the fields in the **Edit Manual Finding** window and select **Save Changes**.
5. To remove an entry, use the delete button on its row and confirm.

## See also {#see-also}

- [Finding page](finding-page.md)
- [Changing status and bulk actions](changing-a-status.md)
- [Findings workbench](workbench.md)
- [Project management](../projects/project-management.md)
