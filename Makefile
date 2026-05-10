obj-m += demo.o 
ccflags-y += -Wno-declaration-after-statement -Wunused-variable -Wunused-function
PWD := $(CURDIR)

all:
	$(MAKE) -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules 

clean:
	$(MAKE) -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean