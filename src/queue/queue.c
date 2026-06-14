#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include "queue.h"

#include "../segment/segment.h"
#include "../logger/logger.h"

static node_t* 
node_init(segment_t *segment){
  node_t *node = calloc(1, sizeof(node_t));
  assert(node != NULL && "node alloc failed");

  node->segment = segment;
  return node;
}

void 
node_free(node_t *node){
  free(node);
}

queue_t* 
queue_init(void){
  queue_t* queue = calloc(1, sizeof(queue_t));
  assert(queue != NULL && "queue alloc failed");

  queue->head = NULL; 
  return queue;
}

void 
queue_print(queue_t *queue){
  node_t *node = queue->head;
  assert(node != NULL && "please add at least one node");
  for(size_t i = 0; i < queue->size; i++){
    logger_log(__func__, "[node %lu]\n", i);
    segment_print(node->segment);
    node = node->next;
  }
}

void 
queue_push(queue_t *queue, segment_t *segment){
  node_t *node = NULL;
  if(queue->head == NULL){
    node = node_init(segment);
    queue->head = node;
    queue->tail = node;
  }
  else{
    node = queue->tail;
    node->next = node_init(segment);
    node->next->prev = node;
    queue->tail = node->next;
  }
  
  queue->size++;
}

segment_t* 
queue_pop(queue_t *queue){
  if(queue->size == 0) return NULL;

  segment_t* segment;
  node_t *prev_head = queue->head;
  queue->head = queue->size > 1 ? queue->head->next : NULL;
  queue->size--;
  segment = prev_head->segment;

  /* we must not forget to free it */
  node_free(prev_head);
  return segment;
}

void 
queue_free(queue_t *queue){
  node_t *tail = queue->tail;
  node_t *prev = NULL;
  for(size_t i = queue->size; i > 0; i--){
    prev = tail->prev;
    node_free(tail);
    tail = prev; 
  }
  queue->size = 0;
  free(queue);
}
