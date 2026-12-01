#include "globals.h"

int main()
{
	std::cout << "dll path: ";
	std::getline(std::cin, g::dllPath);

	std::cout << "process name: ";
	std::getline(std::cin, g::proccessName);

	std::cout << "1 = inject\n2 = inject + unload\n> ";
	std::cin >> g::option;

	if (g::option != 1 && g::option != 2)
	{
		std::cout << "[-] bad option\n";
		return 1;
	}

	return std_inject() ? 0 : 1;
}