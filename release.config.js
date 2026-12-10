// The default Angular parser ignores `type!:` headers. Recognise them as
// breaking changes, so a `feat!:` / `fix(cli)!:` PR title alone triggers a
// major release and shows up in the release notes.
const parserOpts = {
  breakingHeaderPattern: /^(\w*)(?:\((.*)\))?!: (.*)$/,
};

const config = {
  branches: ['main', 'master'],

  "plugins": [
    [
      "@semantic-release/commit-analyzer",
      {
        parserOpts,
        "releaseRules": [
          { "type": "major", "release": "major" }
        ]
      }
    ],
    ["@semantic-release/release-notes-generator", { parserOpts }],
    [
      "@semantic-release/changelog",
      {
        "changelogFile": "CHANGELOG.md"
      }
    ],
    [
      "@semantic-release/exec",
      {
        "prepareCmd": "echo ${nextRelease.version} > .VERSION && uv version ${nextRelease.version} && uv build"
      }
    ],
    [
      "@semantic-release/git",
      {
        "assets": ["CHANGELOG.md", "pyproject.toml", "uv.lock", ".VERSION"],
        "message": "chore(Release 🚀): ${nextRelease.version} [skip ci]\n\n${nextRelease.notes}"
      }
    ],
    [
      "@semantic-release/exec",
      {
        // Runs after @semantic-release/git has pushed the release commit and
        // before the tag is pushed. Without the pause GitHub sometimes rejects
        // the tag push ("missing necessary objects") because it has not caught
        // up with the commit pushed half a second earlier.
        "prepareCmd": "sleep 10"
      }
    ],
    [
      "@semantic-release/github",
      {
        "assets": [
          { "path": "dist/*.whl", "label": "Python Wheel" },
          { "path": "dist/*.tar.gz", "label": "Source Distribution" }
        ],
        "successComment": false,
        "failComment": false,
        "releasedLabels": false,
        "addReleases": "bottom"
      }
    ]
  ],
};
module.exports = config;
