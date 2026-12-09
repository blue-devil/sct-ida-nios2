.text
.global _start, pointer_call, raw_call, explicit_offset, member_load, stack_store, switch_jump, case_zero
.type _start, @function
_start:
    movia gp, slots
    addi sp, sp, -16
stack_store:
    stw ra, 12(sp)
    ldw r8, 0(gp)
pointer_call:
    callr r8
    ldw r9, 4(gp)
raw_call:
    callr r9
explicit_offset:
    ori r11, zero, 4
member_load:
    ldw r12, 4(r4)
    call dispatch
    ldw ra, 12(sp)
    addi sp, sp, 16
    ret
.size _start, . - _start

.type pointed, @function
pointed:
    ret
.size pointed, . - pointed

.type dispatch, @function
dispatch:
    movi r3, 2
    bgeu r4, r3, default_case
    movia r8, case_table
    slli r5, r4, 2
    add r5, r5, r8
    ldw r2, 0(r5)
switch_jump:
    jmp r2
case_zero:
    movi r2, 10
    ret
case_one:
    movi r2, 11
    ret
default_case:
    movi r2, -1
    ret
.size dispatch, . - dispatch

.data
.global slots
.type slots, @object
slots:
    .word pointed
    .word pointed
.size slots, . - slots
.type case_table, @object
case_table:
    .word case_zero
    .word case_one
.size case_table, . - case_table
