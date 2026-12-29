/*
 * DarwinBaseband: IOKit Cellular / Baseband interface and service nubs
 * (hacki-oss-distributions).
 *
 * Bridges Darwin's en1 cellular link (cell.c / gsi_modem.c) into IORegistry so
 * configd / SystemConfiguration discover en1 as a network interface and
 * CommCenter / CoreTelephony see baseband presence without AppleBasebandPCI.
 */

#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <sys/board/services.h>

class IOCellularController : public IOService
{
	OSDeclareDefaultStructors(IOCellularController);
};

OSDefineMetaClassAndStructors(IOCellularController, IOService);

class DarwinCellularInterface : public IOService
{
	OSDeclareDefaultStructors(DarwinCellularInterface);

public:
	virtual IOReturn newUserClient(task_t owningTask, void * securityID, UInt32 type, OSDictionary * properties,
	    IOUserClient ** handler) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(DarwinCellularInterface, IOService);

IOReturn
DarwinCellularInterface::newUserClient(task_t owningTask __unused, void * securityID __unused, UInt32 type,
    OSDictionary * properties __unused, IOUserClient ** handler __unused)
{
	static unsigned said;

	if (said++ < 8) {
		IOLog("DarwinCellular: user client type %u requested\n", (unsigned)type);
	}
	return kIOReturnUnsupported;
}

class DarwinIPAppender : public IOService
{
	OSDeclareDefaultStructors(DarwinIPAppender);
};

OSDefineMetaClassAndStructors(DarwinIPAppender, IOService);

static IOService *
publish_service(IOService * service, IOService * provider, const char * name)
{
	if (service == NULL || !service->attach(provider)) {
		OSSafeReleaseNULL(service);
		return NULL;
	}
	service->setName(name);
	if (!service->start(provider)) {
		service->detach(provider);
		service->release();
		return NULL;
	}
	service->registerService();
	return service;
}

void
DarwinCellularStart(const char * interface, const uint8_t * address)
{
	static bool started;

	if (OSCompareAndSwap8(0, 1, (volatile UInt8 *)&started) == false) {
		IOLog("DarwinCellular: %s: cellular interface already registered\n", interface);
		return;
	}

	IOService * platform = IOService::getPlatform();
	OSDictionary * match = IOService::nameMatching("baseband");
	IOService * node = match != NULL ? IOService::copyMatchingService(match) : NULL;
	IOCellularController * controller = OSTypeAlloc(IOCellularController);
	DarwinCellularInterface * netif = OSTypeAlloc(DarwinCellularInterface);
	DarwinIPAppender * appender = OSTypeAlloc(DarwinIPAppender);
	OSData * mac = NULL;
	OSNumber * number = NULL;
	unsigned long long unit = 1;

	OSSafeReleaseNULL(match);
	if (platform == NULL || controller == NULL || netif == NULL ||
	    !controller->init() || !netif->init()) {
		OSSafeReleaseNULL(controller);
		OSSafeReleaseNULL(netif);
		OSSafeReleaseNULL(appender);
		OSSafeReleaseNULL(node);
		started = 0;
		return;
	}

	if (address != NULL && (mac = OSData::withBytes(address, 6)) != NULL) {
		controller->setProperty("IOMACAddress", mac);
		if (node != NULL) {
			node->setProperty("local-mac-address", mac);
		}
		mac->release();
	}
	controller->setProperty("IOBuiltin", true);
	controller->setProperty("DarwinCellularModem", true);

	IOService * parent = node != NULL ? node : platform;
	controller = (IOCellularController *)publish_service(controller, parent, "DarwinCellularController");
	OSSafeReleaseNULL(node);
	if (controller == NULL) {
		OSSafeReleaseNULL(netif);
		OSSafeReleaseNULL(appender);
		started = 0;
		return;
	}

	netif->setProperty("IOInterfaceName", interface);
	netif->setProperty("BSD Name", interface);
	netif->setProperty("IOInterfaceNamePrefix", "en");
	if ((number = OSNumber::withNumber(6ULL, 32)) != NULL) { /* IFT_ETHER */
		netif->setProperty("IOInterfaceType", number);
		number->release();
	}
	for (const char * digit = interface + 2; digit[0] != 0; digit++) {
		if (*digit >= '0' && *digit <= '9') {
			unit = 0;
			while (*digit >= '0' && *digit <= '9') {
				unit = unit * 10 + (unsigned long long)(*digit - '0');
				digit++;
			}
			break;
		}
	}
	if ((number = OSNumber::withNumber(unit, 32)) != NULL) {
		netif->setProperty("IOInterfaceUnit", number);
		number->release();
	}
	netif->setProperty("IOBuiltin", true);
	netif->setProperty("IOPrimaryInterface", false);
	netif->setProperty("CellularInterface", true);
	if (publish_service(netif, controller, "DarwinCellular") != NULL) {
		netif->release();
	}

	if (appender != NULL && appender->init()) {
		appender->setProperty("IOProviderClass", "IOService");
		if (publish_service(appender, controller, "AppleIPAppender") != NULL) {
			appender->release();
		}
	}
	controller->release();
}
