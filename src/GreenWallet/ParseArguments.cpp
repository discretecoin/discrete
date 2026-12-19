// Copyright (c) 2018, The TurtleCoin Developers
// Copyright (c) 2018-2019, The Karbo Developers
//
// Please see the included LICENSE file for more information.

/////////////////////////////////////
#include <GreenWallet/ParseArguments.h>
/////////////////////////////////////

#include "CryptoNoteConfig.h"

#include <iomanip>
#include <initializer_list>
#include <iostream>

#include "version.h"

#include <Common/UrlTools.h>
#include <Common/PathTools.h>
#include <Common/PrivateFile.h>
#include <GreenWallet/WalletConfig.h>

/* Thanks to https://stackoverflow.com/users/85381/iain for this small command
   line parsing snippet! https://stackoverflow.com/a/868894/8737306 */
char* getCmdOption(char ** begin, char ** end, const std::string & option)
{
    auto it = std::find(begin, end, option);

    if (it != end && ++it != end)
    {
        return *it;
    }

    return 0;
}

bool cmdOptionExists(char** begin, char** end, const std::string& option)
{
    return std::find(begin, end, option) != end;
}

Config parseArguments(int argc, char **argv)
{
    Config config;

    if (cmdOptionExists(argv, argv+argc, "-h")
     || cmdOptionExists(argv, argv+argc, "--help"))
    {
        helpMessage();
        config.exit = true;
        return config;
    }

    if (cmdOptionExists(argv, argv+argc, "-v")
     || cmdOptionExists(argv, argv+argc, "--version"))
    {
        std::cout << getVersion() << std::endl;
        config.exit = true;
        return config;
    }

    if (cmdOptionExists(argv, argv+argc, "--wallet-file"))
    {
        char *wallet = getCmdOption(argv, argv+argc, "--wallet-file");

        if (!wallet)
        {
            std::cout << "--wallet-file was specified, but no wallet file "
                      << "was given!" << std::endl;

            helpMessage();
            config.exit = true;
            return config;
        }

        config.walletFile = std::string(wallet);
        config.walletGiven = true;
    }

    char **passwordArg = std::find_if(argv + 1, argv + argc, [](const char* arg) {
        return std::string(arg) == "--password" || std::string(arg).compare(0, 11, "--password=") == 0;
    });
    if (passwordArg != argv + argc)
    {
        const std::string arg(*passwordArg);
        if (arg != "--password")
        {
            config.walletPass = arg.substr(11);
        }
        else if (passwordArg + 1 != argv + argc)
        {
            config.walletPass = *(passwordArg + 1);
        }
        else
        {
            std::cerr << "--password was specified, but no password was given!" << std::endl;
            config.exitCode = 1;
            config.exit = true;
            return config;
        }
        config.passGiven = true;
        std::cerr << "Warning: a password on the command line is visible in the process list and shell history. "
                  << "The password prompt or --password-file avoids this." << std::endl;
    }

    if (cmdOptionExists(argv, argv+argc, "--password-file"))
    {
        const char* path = getCmdOption(argv, argv+argc, "--password-file");
        try {
            if (!path) throw std::runtime_error("Missing --password-file path");
            bool privateAccess;
            std::string password = Common::readWalletFile(path, privateAccess);
            if (!privateAccess)
                std::cerr << "Warning: other users may be able to read the password file: " << path << std::endl;
            if (!password.empty() && password.back() == '\n') password.pop_back();
            if (!password.empty() && password.back() == '\r') password.pop_back();
            config.walletPass = std::move(password);
            config.passGiven = true;
        } catch (const std::exception& e) {
            std::cerr << e.what() << std::endl;
            config.exitCode = 1;
            config.exit = true;
            return config;
        }
    }

    if (cmdOptionExists(argv, argv+argc, "--remote-daemon"))
    {
        char *url = getCmdOption(argv, argv + argc, "--remote-daemon");

        /* No url following --remote-daemon */
        if (!url)
        {
            std::cout << "--remote-daemon was specified, but no daemon was "
                      << "given!" << std::endl;

            helpMessage();

            config.exit = true;
        }
        else
        {
            std::string urlString(url);

            if (!Common::parseUrlAddress(urlString, config.host, config.port,
                                         config.path, config.ssl)) {

                std::cout << "Failed to parse daemon address!" << std::endl;
                config.exit = true;
            }

        }
    }

    if (cmdOptionExists(argv, argv+argc, "--daemon-cert"))
    {
        char *certPath = getCmdOption(argv, argv + argc, "--daemon-cert");

        if (!certPath)
        {
            std::cout << "--daemon-cert was specified, but no cert was "
                      << "given!" << std::endl;

            helpMessage();

            config.exit = true;
        }
        else
        {
            config.daemonCert = certPath;

            if (!Common::validateCertPath(config.daemonCert)) {

                std::cout << "Custom cert file could not be found!" << std::endl;
            }

        }
    }

    if (cmdOptionExists(argv, argv+argc, "--daemon-no-verify"))
    {
      config.disableVerify = true;
    }

    if (cmdOptionExists(argv, argv+argc, "--testnet"))
    {
      config.testnet = true;
      // The local testnet daemon listens on the testnet RPC port.
      if (!cmdOptionExists(argv, argv+argc, "--remote-daemon"))
      {
        config.port = CryptoNote::TESTNET_RPC_DEFAULT_PORT;
      }
    }

    if (cmdOptionExists(argv, argv+argc, "--trusted-daemon"))
    {
      config.trustedDaemon = true;
    }

    return config;
}

std::string getVersion()
{
    return WalletConfig::coinName + " v" + PROJECT_VERSION + " "
         + WalletConfig::walletName;
}

std::vector<CLICommand> getCLICommands()
{
    std::vector<CLICommand> commands =
    {
        {"--help", "Display this help message and exit", "-h", true, false},

        {"--version", "Display the version information and exit", "-v", true,
         false},

        {"--remote-daemon <url>", "Connect to the remote daemon at <url>", "",
         false, true},

        {"--testnet", "Use testnet network/address parameters", "", false, false},

        {"--daemon-cert <path>", "Custom cert file at <path> for performing verification", "",
         false, true},

        {"--daemon-no-verify", "Disable verification procedure", "", false, false},

        {"--trusted-daemon", "Authorize this daemon to resolve account numbers. Only "
         "effective for a custom remote daemon over verified HTTPS",
         "", false, false},

        {"--wallet-file <file>", "Open the wallet <file>", "", false, true},

        {"--password <pass>", "Use the password <pass> to open the wallet. Visible in the process "
         "list and shell history", "", false, true},

        {"--password-file <path>", "Read the wallet password from a file", "",
         false, true}
    };

    /* Pop em in alphabetical order */
    std::sort(commands.begin(), commands.end(), [](const CLICommand &lhs,
                                                   const CLICommand &rhs)
    {
        return lhs.name < rhs.name;
    });


    return commands;
}

void helpMessage()
{
    std::cout << getVersion() << std::endl;

    const auto commands = getCLICommands();

    std::cout << std::endl
              << WalletConfig::walletName;

    for (auto &command : commands)
    {
        if (command.hasArgument)
        {
            std::cout << " [" << command.name << "]";
        }
    }

    std::cout << std::endl << std::endl
              << "Commands: " << std::endl;

    for (auto &command : commands)
    {
        if (command.hasShortName)
        {
            std::cout << "  " << command.shortName << ", "
                      << std::left << std::setw(25) << command.name
                      << command.description << std::endl;
        }
        else
        {
            std::cout << "      " << std::left << std::setw(25) << command.name
                      << command.description << std::endl;
        }
    }
}
