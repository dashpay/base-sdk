/*!
 * Copyright (c) 2026-present, The Dash Core developers
 * SPDX-License-Identifier: MIT
 * See the accompanying file LICENSE or https://opensource.org/license/MIT
 */

// @ts-check

const TITLE = "Daily build fails on `develop`";

/**
 * Keeps one issue open for as long as the daily build fails.
 *
 * @param {{ github: any, context: import("@actions/github").context }} params
 */
module.exports = async ({ github, context }) => {
  const { owner, repo } = context.repo;
  const failed = process.env.FAILED === "true";
  const body = `[Run ${context.runId}](${context.serverUrl}/${owner}/${repo}/actions/runs/${context.runId}) of ${context.sha} ${failed ? "failed" : "passed"}.`;

  const issues = await github.paginate(github.rest.issues.listForRepo, {
    owner,
    repo,
    state: "open",
    creator: "github-actions[bot]",
    per_page: 100,
  });
  const open = issues.find((issue) => issue.title === TITLE);

  if (open) {
    await github.rest.issues.createComment({ owner, repo, issue_number: open.number, body });
    if (!failed) {
      await github.rest.issues.update({ owner, repo, issue_number: open.number, state: "closed" });
    }
  } else if (failed) {
    await github.rest.issues.create({ owner, repo, title: TITLE, body });
  }
};
