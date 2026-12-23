"""The CI targets the integration wizard and the CI pages offer (CIGEN-03, K6).

One `CiTarget` per generator target (`ci_generator.TARGETS`): what the wizard's first step shows as a card, what the
"before the first run" list says about the token and the optional variables, and what a CI page documents. The
generator modules stay as they are (they are CIGEN-02's); this record is bound to them instead:

* `variables` is the very tuple a module defines (`ci_pipelines.GITLAB_VARIABLES`, `ci_github.GITHUB_VARIABLES`) or,
  where a module has no constant (Azure DevOps, Jenkins), the mapping its generated text writes;
* `token_name` for Jenkins is `ci_jenkins.CREDENTIALS_ID`;
* `filename_pattern`, `needs_docker`, `upload_in_own_job`, `default_branch` and `modes` are facts about the generated
  text, and `tests/test_cigen_03_service.py` compares each with `ci_generator.generate()` for every recipe, so a
  generator change that makes one untrue fails a test instead of leaving the wizard wrong.

The prose (`description`, `file_hint`, `token_place`, `variable_place`, `notes`) is written for people, marked for
translation, and never mentions a token's value. `status` is data the organizer sets after CIGEN-02's real-CI
acceptance (its D9): `recommended`, `verified`, `untried` or empty.
"""
from __future__ import annotations

from dataclasses import dataclass

from flask_babel import lazy_gettext

from services import ci_generator as gen
from services import ci_github, ci_jenkins, ci_pipelines

#: What `CiTarget.status` may hold besides the empty string.
RECOMMENDED, VERIFIED, UNTRIED = 'recommended', 'verified', 'untried'
STATUSES = (RECOMMENDED, VERIFIED, UNTRIED)


def slug(text) -> str:
    """The slug generated file names and the documentation URLs use: lower case, `[a-z0-9-]` only."""
    return gen._slug(str(text))


@dataclass(frozen=True)
class CiTarget:
    key: str                    # an `ci_generator.TARGETS` member: the `target` argument of `generate()`
    label: object               # "GitLab CI"; a lazy string where the name is a word ("Shell script")
    icon: str                   # a Lucide sprite name
    description: object         # one or two sentences: what you get
    file_hint: object           # where the generated file goes, in words
    filename_pattern: str       # `generate().filename` with {slug} and {mode} placeholders
    token_name: str             # what the person creates for the token: a variable, or Jenkins' credential id
    token_place: object         # where that is created, in words
    variable_place: object      # where the optional variables (SECOPS_URL, SECOPS_NEW_STREAM) are set
    variables: tuple            # ((SECOPS variable, the CI's own variable it is taken from), ...); () = set by hand
    default_branch: str         # the branch the generated code runs on: a CI variable or the literal name
    needs_docker: bool          # the scanner runs with `docker run` on the runner
    upload_in_own_job: bool     # the upload is a separate job with its own image, not a step
    modes: tuple                # the `ci_recipes` modes this target can generate
    status: str                 # RECOMMENDED / VERIFIED / UNTRIED, or ''
    notes: tuple                # how the generated code behaves, one sentence each

    def filename(self, recipe, mode) -> str:
        """The file name `generate(recipe, target=self.key, mode=mode)` suggests."""
        return self.filename_pattern.format(slug=slug(recipe.scanner), mode=mode)


_UPLOAD, _FULL = 'upload', 'full'

GITLAB = CiTarget(
    key=gen.GITLAB,
    label='GitLab CI',
    icon='gitlab',
    description=lazy_gettext("Two jobs for your .gitlab-ci.yml: the scan in the scanner's own image, the upload in a "
                             'curl image, the report as an artifact between them.'),
    file_hint=lazy_gettext('Jobs to add to your .gitlab-ci.yml'),
    filename_pattern='secops-{slug}.gitlab-ci.yml',
    token_name='SECOPS_API_TOKEN',
    token_place=lazy_gettext('A masked, protected CI/CD variable (Settings › CI/CD › Variables)'),
    variable_place=lazy_gettext('CI/CD variable'),
    variables=ci_pipelines.GITLAB_VARIABLES,
    default_branch='$CI_DEFAULT_BRANCH',
    needs_docker=False,
    upload_in_own_job=True,
    modes=(_UPLOAD, _FULL),
    status=RECOMMENDED,
    notes=(
        lazy_gettext('Two jobs in the test stage: one runs the scanner in its own pinned image and keeps the report '
                     'as an artifact for one day, the other uploads it from a small curl image and is the only job '
                     'that reads the token. Upload-only mode is just the upload job.'),
        lazy_gettext('Both jobs run on your default branch only. Branches do not separate scan streams, so a scan '
                     "of a merge request or a feature branch would close the default branch's findings."),
        lazy_gettext('The variable is masked and protected. GitLab passes a protected variable only to pipelines on '
                     'protected branches and tags, and a default branch usually is one.'),
        lazy_gettext('A failed scan uploads nothing: only a clean exit code or a "found something" code lets the '
                     'report through, and the upload job needs the scan job.'),
        lazy_gettext('There is no stages block: the jobs use the stage test, so rename it if yours differs. An '
                     'upload-only job needs a needs line for the job that writes the report.'),
        lazy_gettext('The names you typed stay literal: they are single-quoted shell words inside script, where '
                     'GitLab expands nothing.'),
        lazy_gettext('The repository address is CI_PROJECT_URL. CI_REPOSITORY_URL is never used: it is the clone '
                     'address with the job token in it.'),
    ),
)

GITHUB = CiTarget(
    key=gen.GITHUB,
    label='GitHub Actions',
    icon='github',
    description=lazy_gettext('One workflow file, one job on ubuntu-latest: the scanner runs with docker run on the '
                             'runner, the upload from its shell.'),
    file_hint=lazy_gettext('A workflow file for .github/workflows/'),
    filename_pattern='secops-{slug}.yml',
    token_name='SECOPS_API_TOKEN',
    token_place=lazy_gettext('A repository secret (Settings › Secrets and variables › Actions)'),
    variable_place=lazy_gettext('Repository variable'),
    variables=ci_github.GITHUB_VARIABLES,
    default_branch='main',
    needs_docker=True,
    upload_in_own_job=False,
    modes=(_UPLOAD, _FULL),
    status='',
    notes=(
        lazy_gettext('One job on ubuntu-latest with a checkout pinned by commit, a Scan step that runs the scanner '
                     'with docker run, and an Upload step. Both steps run under sh.'),
        lazy_gettext('It runs on pushes to main and on manual runs, never on pull requests or other branches: '
                     "branches do not separate scan streams, so another branch's scan would close the default "
                     "branch's findings. Change main if your default branch has another name."),
        lazy_gettext('The token is the repository secret, mapped into the Upload step only. SECOPS_URL and '
                     'SECOPS_NEW_STREAM are repository variables.'),
        lazy_gettext("The scanner runs as the runner's user with its cache outside the checkout, so it never scans "
                     'its own cache.'),
        lazy_gettext('Actions evaluates ${{ … }} expressions before the shell sees a script. A name you typed that '
                     'contains one is written so Actions finds no expression, and the shell still reads your exact '
                     'text.'),
        lazy_gettext('The repository address is the server and the repository name put together '
                     '(GITHUB_SERVER_URL and GITHUB_REPOSITORY).'),
    ),
)

AZURE = CiTarget(
    key=gen.AZURE,
    label='Azure DevOps',
    icon='cloud',
    description=lazy_gettext('One pipeline file on an ubuntu agent: docker run for the scanner, the upload from the '
                             'agent shell.'),
    file_hint=lazy_gettext('A pipeline file for Azure Pipelines'),
    filename_pattern='azure-pipelines-secops-{slug}.yml',
    token_name='SECOPS_API_TOKEN',
    token_place=lazy_gettext('A secret pipeline variable'),
    variable_place=lazy_gettext('Pipeline variable'),
    variables=(('SECOPS_BUILD_ID', 'BUILD_BUILDID'), ('SECOPS_COMMIT', 'BUILD_SOURCEVERSION'),
               ('SECOPS_BRANCH', 'BUILD_SOURCEBRANCH'), ('SECOPS_REPOSITORY_URL', 'BUILD_REPOSITORY_URI')),
    default_branch='main',
    needs_docker=True,
    upload_in_own_job=False,
    modes=(_UPLOAD, _FULL),
    status=UNTRIED,
    notes=(
        lazy_gettext('One job on an ubuntu-latest agent: a checkout, a Scan step that runs the scanner with docker '
                     'run, and an Upload step. Azure runs script steps with bash; the scripts are POSIX sh and '
                     'behave the same under it.'),
        lazy_gettext('It runs on pushes to main only and never builds pull requests: branches do not separate scan '
                     "streams, so another branch's scan would close the default branch's findings. Change main if "
                     'your default branch has another name.'),
        lazy_gettext("The secret variable is mapped into the Upload step's environment explicitly, as Azure "
                     'requires. A secret that is not defined stays as its own macro text, so the step stops and '
                     'says so instead of sending it.'),
        lazy_gettext('Azure expands $(name) macros, ${{ … }} template expressions and $[ … ] runtime expressions '
                     'in a script before the shell sees it. In a name you typed each one is written so Azure finds '
                     'no expression, and the shell still reads your exact text.'),
        lazy_gettext('The repository address is Build.Repository.Uri. Azure Repos writes it with the organisation '
                     'in front of the host (https://org@dev.azure.com/...); the upload removes that part.'),
    ),
)

JENKINS = CiTarget(
    key=gen.JENKINS,
    label='Jenkins',
    icon='server',
    description=lazy_gettext('A declarative Jenkinsfile with a scan and an upload stage; the agent needs Docker and '
                             'curl.'),
    file_hint=lazy_gettext('A Jenkinsfile with two stages'),
    filename_pattern='Jenkinsfile.secops-{slug}',
    token_name=ci_jenkins.CREDENTIALS_ID,
    token_place=lazy_gettext('A Secret text credential with the id secops-api-token'),
    variable_place=lazy_gettext('Environment variable of the build'),
    variables=(('SECOPS_BUILD_ID', 'BUILD_NUMBER'), ('SECOPS_COMMIT', 'GIT_COMMIT'),
               ('SECOPS_BRANCH', 'BRANCH_NAME'), ('SECOPS_REPOSITORY_URL', 'GIT_URL')),
    default_branch='main',
    needs_docker=True,
    upload_in_own_job=False,
    modes=(_UPLOAD, _FULL),
    status=UNTRIED,
    notes=(
        lazy_gettext('A Scan stage that runs the scanner with docker run and an Upload stage, on one agent and '
                     'one workspace. The agent needs Docker and curl.'),
        lazy_gettext('The token is bound to SECOPS_API_TOKEN with withCredentials in the Upload stage only.'),
        lazy_gettext('Both stages have a when condition on the branch main. It exists in Multibranch Pipelines; a '
                     'single-branch Pipeline job has no branch and skips the stages, so remove the when blocks '
                     'there. Change main if your default branch has another name.'),
        lazy_gettext('Each sh body starts with #!/bin/sh, so Jenkins runs it as written instead of with sh -xe, whose '
                     'trace would print the commands that carry the token.'),
        lazy_gettext('The repository address is GIT_URL, which the Git plugin sets. A remote with credentials loses '
                     'them, and an SSH remote is not sent: only an http(s) address is stored.'),
    ),
)

BITBUCKET = CiTarget(
    key=gen.BITBUCKET,
    label='Bitbucket Pipelines',
    icon='folder-git-2',
    description=lazy_gettext("Two steps for your bitbucket-pipelines.yml: the scan in the scanner's own image, the "
                             'upload in a curl image, the report as an artifact between them.'),
    file_hint=lazy_gettext('Steps for your bitbucket-pipelines.yml'),
    filename_pattern='bitbucket-pipelines-secops-{slug}.yml',
    token_name='SECOPS_API_TOKEN',
    token_place=lazy_gettext('A secured repository variable (Repository settings › Pipelines › Repository variables)'),
    variable_place=lazy_gettext('Repository variable'),
    variables=(('SECOPS_BUILD_ID', 'BITBUCKET_BUILD_NUMBER'), ('SECOPS_COMMIT', 'BITBUCKET_COMMIT'),
               ('SECOPS_BRANCH', 'BITBUCKET_BRANCH'), ('SECOPS_REPOSITORY_URL', 'BITBUCKET_GIT_HTTP_ORIGIN')),
    default_branch='main',
    needs_docker=False,
    upload_in_own_job=True,
    modes=(_UPLOAD, _FULL),
    status=UNTRIED,
    notes=(
        lazy_gettext('Two steps in a pipeline for main: one runs the scanner in its own pinned image and keeps the '
                     'report as an artifact, the other uploads it from a small curl image. Upload-only mode is just '
                     'the upload step, after the step of yours that writes the report.'),
        lazy_gettext('It runs on pushes to main only, never on pull requests or tags: branches do not separate scan '
                     "streams, so another branch's scan would close the default branch's findings. Change main if "
                     'your default branch has another name.'),
        lazy_gettext('The token is a secured repository variable. Bitbucket puts a repository variable in every step, '
                     'and only the upload step uses it.'),
        lazy_gettext("The scanner does not use the Docker service: Bitbucket Cloud lets docker run mount only paths "
                     'under the clone directory, which leaves no place for a scanner cache outside the checkout.'),
        lazy_gettext('The address sent as repository_url is Bitbucket\'s origin (BITBUCKET_GIT_HTTP_ORIGIN) over '
                     'https, without credentials. A tag build sends the tag as the branch.'),
        lazy_gettext('Bitbucket does not document how it treats an image\'s own entrypoint or which shell it starts '
                     'in an image without bash, so this file has not run on a real pipeline yet.'),
    ),
)

SHELL = CiTarget(
    key=gen.SHELL,
    label=lazy_gettext('Shell script'),
    icon='code',
    description=lazy_gettext('A POSIX sh script for any CI or a workstation: runs the scanner from PATH, then '
                             'uploads. Needs curl, sed and tr.'),
    file_hint=lazy_gettext('A POSIX sh script'),
    filename_pattern='secops-{slug}-{mode}.sh',
    token_name='SECOPS_API_TOKEN',
    token_place=lazy_gettext('An environment variable'),
    variable_place=lazy_gettext('Environment variable'),
    variables=(),
    default_branch='',
    needs_docker=False,
    upload_in_own_job=False,
    modes=(_UPLOAD, _FULL),
    status='',
    notes=(
        lazy_gettext('A POSIX sh script, checked under dash. It needs curl, sed and tr; jq only pretty-prints the '
                     'answer when it is installed.'),
        lazy_gettext("In run mode it runs the scanner from PATH (the script's header names the pinned image to take "
                     "it from), then uploads, but only when the scanner's exit code means a clean run or findings. "
                     'Any other exit code stops before the upload.'),
        lazy_gettext('With close_old_findings on it sends the preflight first and stops before it would start a new '
                     'stream, unless SECOPS_NEW_STREAM is true.'),
        lazy_gettext('The token is read from SECOPS_API_TOKEN and handed to curl on stdin, never on its command '
                     'line.'),
        lazy_gettext('Every text field goes through --form-string, so a value that begins with @ is sent as text and '
                     'never read as a file.'),
        lazy_gettext('SECOPS_REPOSITORY_URL is sent as repository_url when set. Credentials, a query and a fragment '
                     'are removed first, and an address that is not http(s) (an SSH remote, for one) is not sent.'),
    ),
)

CURL = CiTarget(
    key=gen.CURL,
    label='curl',
    icon='upload',
    description=lazy_gettext('One curl command that uploads a report you already have. No scan, no preflight.'),
    file_hint=lazy_gettext('One curl command'),
    filename_pattern='secops-{slug}-{mode}.txt',
    token_name='SECOPS_API_TOKEN',
    token_place=lazy_gettext('An environment variable'),
    variable_place=lazy_gettext('Environment variable'),
    variables=(),
    default_branch='',
    needs_docker=False,
    upload_in_own_job=False,
    modes=(_UPLOAD,),
    status='',
    notes=(
        lazy_gettext('One curl command that uploads a report you already have: no scan, and no preflight, so it '
                     'cannot warn before a new stream starts.'),
        lazy_gettext('With close_old_findings on, the command carries a comment naming the preflight address to call '
                     'first when the stream may be new.'),
        lazy_gettext('The token is read from SECOPS_API_TOKEN and handed to curl on stdin, never on its command '
                     'line.'),
        lazy_gettext('SECOPS_URL overrides the address in the command. SECOPS_BRANCH, SECOPS_BUILD_ID and '
                     'SECOPS_COMMIT are sent only when set; with the last two, a retried upload returns the earlier '
                     'import instead of importing twice.'),
        lazy_gettext('SECOPS_REPOSITORY_URL is sent as repository_url when set, cleaned the same way as in the shell '
                     'script. A refused address goes up empty, which the dashboard ignores.'),
    ),
)

#: In the order the wizard's first step shows them.
REGISTRY = (GITLAB, GITHUB, AZURE, JENKINS, BITBUCKET, SHELL, CURL)
BY_KEY = {target.key: target for target in REGISTRY}


def get(key) -> CiTarget | None:
    """The target for a `ci_generator` target key (case does not matter), or None."""
    return BY_KEY.get(str(key or '').strip().lower())


def keys() -> tuple:
    return tuple(target.key for target in REGISTRY)
