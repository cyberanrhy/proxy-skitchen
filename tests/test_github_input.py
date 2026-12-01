import unittest

from proxy_skitchen.models import parse_github_repo_input

REPO = "cyberanrhy/skitchen-public-VPN"


class TestParseGithubRepoInput(unittest.TestCase):
    def test_pasted_repo_page_link(self):
        self.assertEqual(parse_github_repo_input(f"https://github.com/{REPO}"), (REPO, None))

    def test_pasted_repo_with_trailing_slash(self):
        self.assertEqual(parse_github_repo_input(f"https://github.com/{REPO}/"), (REPO, None))

    def test_pasted_repo_with_git_suffix(self):
        self.assertEqual(parse_github_repo_input(f"https://github.com/{REPO}.git"), (REPO, None))

    def test_blob_link_with_empty_path(self):
        # The exact value that used to break the push: path after /blob/main/ is empty.
        self.assertEqual(
            parse_github_repo_input(f"https://github.com/{REPO}/blob/main/"), (REPO, None))

    def test_blob_link(self):
        self.assertEqual(
            parse_github_repo_input(f"https://github.com/{REPO}/blob/main/vpn.txt"),
            (REPO, "vpn.txt"))

    def test_blob_link_in_subfolder(self):
        self.assertEqual(
            parse_github_repo_input(f"https://github.com/{REPO}/blob/main/proxy/vpn.txt"),
            (REPO, "proxy/vpn.txt"))

    def test_tree_link(self):
        self.assertEqual(
            parse_github_repo_input(f"https://github.com/{REPO}/tree/main"), (REPO, None))

    def test_raw_link(self):
        self.assertEqual(
            parse_github_repo_input(
                f"https://raw.githubusercontent.com/{REPO}/main/vpn.txt"),
            (REPO, "vpn.txt"))

    def test_short_repo(self):
        self.assertEqual(parse_github_repo_input(REPO), (REPO, None))

    def test_whitespace_is_ignored(self):
        self.assertEqual(parse_github_repo_input(f"  {REPO}/  "), (REPO, None))

    def test_empty_input(self):
        self.assertEqual(parse_github_repo_input(""), ("", None))
        self.assertEqual(parse_github_repo_input(None), ("", None))

    def test_unrecognised_input_is_returned_unchanged(self):
        self.assertEqual(parse_github_repo_input("not a repo"), ("not a repo", None))


if __name__ == "__main__":
    unittest.main()
