// The file of an extension, upgrades, needs and signatures
#include "ugarit/framework/extensions.hpp"

#include <cstdlib>
#include <iostream>

using namespace ugarit::framework;
using namespace ugarit::framework::extensions;

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            std::cerr << "line " << __LINE__ << ": " << #condition << "\n"; \
            std::_Exit(EXIT_FAILURE);                                       \
        }                                                                   \
    } while (false)

namespace {

const std::string file = "\xEF\xBB\xBF-- A comment\n"
                         "--@ extension stock_alarm 1.10.0\r\n"
                         "--@ summary Tells what\n--@ summary to order\n"
                         "--@ needs UgaritDB 1 below 3\n--@ needs base_tools 1.2\n--@ needs other\n"
                         "--@ install\nA;\n-- B\nC;\n"
                         "--@ upgrade 1.0 to 1.1.0\nD;\n--@ upgrade 1.1 to 1.2\nE;\n--@ upgrade 1.2 to 1.10.0\nF;\n--@ upgrade 1.1.0 to 1.10\nG";

void reads() {
    Extension one;
    CHECK(parse(file, one).ok());
    CHECK(one.name == "stock_alarm" && one.version == "1.10.0" && one.summary == "Tells what to order");
    CHECK((one.needs == std::vector<Need>{{"UgaritDB", "1", "3"}, {"base_tools", "1.2", ""}, {"other", "", ""}}));
    CHECK(to_text(one.needs[0]) == "UgaritDB 1 below 3" && to_text(one.needs[2]) == "other");
    CHECK(one.scripts.size() == 5U && one.scripts[0].text == "A;\n-- B\nC;\n" && one.scripts[0].line == 9U && one.scripts[4].text == "G");

    const std::string head = "--@ extension a 1.0\n";
    for (const auto &wrong : std::vector<std::string>{"", "SELECT 1;", "--@ install\n", head, "--@ extension A 1.0\n--@ install\n", "--@ extension a v1\n--@ install\n", "--@ extension a 1.0 x\n--@ install\n",
                                    "--@ extension a 1..0\n--@ install\n", head + "A;\n--@ install\n", head + "--@ install\n--@ install\n", head + "--@ install\n--@ needs b\n", head + head + "--@ install\n",
                                    head + "--@ needs a 2\n--@ install\n", head + "--@ needs b\n--@ needs B 1\n--@ install\n", head + "--@ needs b 1 2\n--@ install\n", head + "--@ needs b 1 below\n--@ install\n",
                                    head + "--@ upgrade 0.1 to 1.0\n--@ install\n", head + "--@ install\n--@ upgrade 1.0 to 0.9\n", head + "--@ install\n--@ upgrade 0.9 to 1.1\n",
                                    head + "--@ install\n--@ upgrade 0.9 to 1.0\n--@ upgrade 0.9 to 1.0\n", head + "--@ install\n--@ upgrade 0.9 1.0\n", head + "--@ install\n--@ other\n", head + "--@ install\n\xFF"}) {
        Extension kept{"kept", {}, {}, {}, {}};
        CHECK(!parse(wrong, kept).ok() && kept.name == "kept");
    }
}

void upgrades() {
    Extension one;
    CHECK(parse(file, one).ok());
    std::vector<const Script *> path;
    CHECK(upgrade_path(one, "1.10", path).ok() && path.empty());
    CHECK(upgrade_path(one, "1.0.0", path).ok() && path.size() == 2U && path[0]->text == "D;\n" && path[1]->text == "G"); // Not over 1.2
    CHECK(upgrade_path(one, "1.2.0", path).ok() && path.size() == 1U && path[0]->text == "F;\n");
    CHECK(!upgrade_path(one, "0.9", path).ok() && path.empty() && !upgrade_path(one, "2", path).ok());

    Present there;
    CHECK(there.trouble(one.needs) == "needs UgaritDB 1 below 3, which is not there");
    there.add("ugaritdb", "v1");
    there.add("Base_Tools", "1.10");
    there.add("other", "0.1");
    CHECK(there.trouble(one.needs).empty());
    there.add("UgaritDB", "3.0");
    CHECK(there.trouble(one.needs) == "needs UgaritDB 1 below 3, but 3.0 is there");
    there.add("UgaritDB", "2.9");
    there.add("base_tools", "1.1");
    CHECK(there.trouble(one.needs) == "needs base_tools 1.2, but 1.1 is there");
}

void signatures() {
    KeyPair ours, theirs;
    CHECK(create_keys(ours).ok() && create_keys(theirs).ok() && ours.private_pem != theirs.private_pem);
    std::string signature, signer, other;
    CHECK(sign(ours.private_pem, file, signature).ok());
    CHECK(verify(ours.public_pem, file, signature, signer).ok() && signer.size() == 16U);
    CHECK(verify(theirs.public_pem + ours.public_pem, file, " " + signature, other).ok() && other == signer);
    CHECK(verify(theirs.public_pem, file, signature, other).code == UGARIT_ERR_INVALID_ARG);
    CHECK(verify(ours.public_pem, file + " ", signature, other).code == UGARIT_ERR_INVALID_ARG);
    CHECK(!verify(ours.public_pem, file, "abcd", other).ok() && !verify("", file, signature, other).ok() && !sign(ours.public_pem, file, other).ok() && !sign("", file, other).ok());
}

} // namespace

int main() {
    reads();
    upgrades();
    signatures();
}
