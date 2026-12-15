#include <stddef.h>
#include <stdlib.h>

// The official LLVM releases use libxml2 only to merge /manifestinput files in lld's COFF linker, which floof never passes
void (*xmlFree)(void*) = free;
void xmlSetGenericErrorFunc(void* ctx, void* handler) {}
void* xmlReadMemory(const char* buffer, int size, const char* url, const char* encoding, int options) { return NULL; }
void* xmlDocGetRootElement(void* doc) { return NULL; }
void* xmlDocSetRootElement(void* doc, void* root) { return NULL; }
void* xmlNewDoc(const void* version) { return NULL; }
void xmlFreeDoc(void* doc) {}
void xmlUnlinkNode(void* node) {}
void xmlFreeNode(void* node) {}
void* xmlAddChild(void* parent, void* node) { return NULL; }
void* xmlNewProp(void* node, const void* name, const void* value) { return NULL; }
void* xmlNewNs(void* node, const void* href, const void* prefix) { return NULL; }
void* xmlCopyNamespace(void* ns) { return NULL; }
void xmlFreeNs(void* ns) {}
void* xmlStrdup(const void* str) { return NULL; }
void xmlDocDumpFormatMemoryEnc(void* doc, void** mem, int* size, const char* encoding, int format)
{
    *mem = NULL;
    *size = 0;
}
