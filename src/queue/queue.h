#pragma once 
#include <stdint.h>
#include <stddef.h>
#include "../segment/segment.h"

typedef struct node_t {
  struct node_t *next;  
  struct node_t *prev;  
  segment_t *segment;
} node_t;

typedef struct queue_t {
  size_t size;  
  node_t *head;
  node_t *tail;
} queue_t;

extern void       node_free(node_t *node);

extern queue_t*   queue_init(void);
extern segment_t* queue_pop(queue_t *queue);
extern void       queue_push(queue_t *queue, segment_t *segment);
extern void       queue_free(queue_t *queue);
extern void       queue_print(queue_t *queue);

/* 
 *
 * Usage example:
 *
 *   int main(){
 *     uint8_t data[] = "Hello world";
 *     uint8_t data2[] = "test123";
 *     node_t *node = NULL;
 *     queue_t *queue = queue_init();

 *     queue_push(queue, data, sizeof(data));
 *     queue_push(queue, data2, sizeof(data2));
 *     queue_push(queue, data2, sizeof(data2));

 *     queue_print(queue);

 *     node = queue_pop(queue);
 *     printf("popped: %s\n", node->data);
 *     node_free(node);

 *     queue_print(queue);

 *     node = queue_pop(queue);
 *     printf("popped: %s\n", node->data);
 *     node_free(node);

 *     queue_print(queue);

 *     queue_free(queue);
 *   }
*/
