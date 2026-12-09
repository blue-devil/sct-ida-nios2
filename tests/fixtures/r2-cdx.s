.section .text
.global _start
.type _start, @function
_start:
    beqz.n r3, .Lframed
    ret.n
.Lframed:
    push.n {ra}
    addi r4, r4, -1
    pop.n {ra}
.size _start, . - _start
